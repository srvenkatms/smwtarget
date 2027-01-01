"""UC-01 from existing HMI audit evidence, without a native-report substitution."""
from copy import deepcopy
from datetime import timedelta
import json
import logging
import uuid

from .case_handoff import canonical_guid
from .cyber_impact_contract import in_phase, validate_result
from .cyber_review import CyberReviewDenied
from .evidence import UTILITY, normalize, utc
from .evidence_query import SourceUnavailable
from .monitoring_email import RECIPIENT
from .monitoring_state import DAILY_ASSESSMENT_LIMIT, WorkflowCapacity
from .monitoring_workflow import EXPECTED_FAILURES
from .utility_config import configuration_digest, integer, text

LOG = logging.getLogger(__name__)
KIND = "hmi-failed-signins"
RECORD_FIELDS = ("eventId", "sourceAssetId", "sourceKind", "observedAt",
                 "ingestedAt", "payload", "provenance")
MONITORING_HELD = {"running", "completed", "unknown", "stale"}


def finding_records(source, workspace, start, end, now):
    if (source["utilityId"] != UTILITY or source["workspaceId"] != workspace
            or source["family"] != "audit" or source["windowStart"] != start.isoformat()
            or source["windowEnd"] != end.isoformat() or source["retrievedAt"] != now.isoformat()
            or source["truncated"] is not False or not isinstance(source["records"], list)
            or len(source["records"]) > 250):
        raise SourceUnavailable("Complete bounded owned HMI audit evidence required")
    groups, seen = {}, set()
    for record in source["records"]:
        canonical_guid(record["eventId"])
        rebuilt = normalize([record["eventId"], record["observedAt"], record["ingestedAt"],
                             "hmi", "hmi-audit", json.dumps(record["payload"]), ""], workspace, now)
        if (record != rebuilt or record["eventId"] in seen
                or not start <= utc(record["observedAt"]) <= end
                or not utc(record["observedAt"]) <= utc(record["ingestedAt"]) <= now):
            raise SourceUnavailable("HMI trigger citation differs from its owned source/window")
        seen.add(record["eventId"])
        payload = record["payload"]
        if (payload["path"], payload["method"], payload["result"]) == ("/login", "POST", 401):
            address = text(payload["source"], 256)
            groups.setdefault(address, []).append({key: deepcopy(record[key]) for key in RECORD_FIELDS})
    findings = []
    for address, records in sorted(groups.items()):
        records.sort(key=lambda item: (utc(item["observedAt"]), item["eventId"]))
        left = 0
        while left + 4 < len(records):
            if utc(records[left + 4]["observedAt"]) - utc(records[left]["observedAt"]) > timedelta(minutes=5):
                left += 1
                continue
            right = left + 5
            while (right < len(records)
                   and utc(records[right]["observedAt"]) - utc(records[left]["observedAt"]) <= timedelta(minutes=5)):
                right += 1
            selected = records[left:right]
            findings.append({
                "kind": KIND, "utilityId": UTILITY, "workspaceId": workspace,
                "detector": "five-distinct-local-hmi-401s-within-five-minutes",
                "reportedSourceAddress": address, "records": selected,
                "activityStart": selected[0]["observedAt"], "activityEnd": selected[-1]["observedAt"],
                "retrievedAt": now.isoformat(),
                "limitations": ["Reported source is an audit field, not verified attacker identity.",
                                "Local HMI failures do not establish Entra sign-in, MFA, compromise or plant impact.",
                                "This is a Target audit-derived finding, not a Sentinel incident read or Perception report."],
            })
            left = right
    return findings


def deterministic_assessment(request):
    limits = {(asset["id"], limit["tag"]): limit
              for asset in request["assets"] for limit in asset["limits"]}
    anomalies = [item for item in request["observations"]
                 if utc(request["activityStart"]) <= utc(item["observedAt"]) <= utc(request["activityEnd"])
                 and not limits[item["assetId"], item["tag"]]["minimum"]
                 <= item["value"] <= limits[item["assetId"], item["tag"]]["maximum"]]
    citations = []
    for phase, (left, right) in request["windows"].items():
        candidates = [item for item in request["observations"]
                      if in_phase(utc(item["observedAt"]), utc(left), utc(right), phase)]
        if candidates:
            citations.append(candidates[0]["eventId"])
    citations += [item["eventId"] for item in request["audit"][:1] + request["security"][:1] + anomalies[:1]]
    result = {
        "outcome": "observed-operational-anomaly" if anomalies else "no-impact-observed-in-available-evidence",
        "severity": "medium" if anomalies else "low",
        "summary": ("A configured-limit exceedance was observed during the failed-login activity."
                    if anomalies else "No configured-limit exceedance was observed in the available historical readings.")
                   + " This bounded check does not establish cyber causation, complete auditing, water safety or current plant state.",
        "evidenceIds": list(dict.fromkeys(citations)),
    }
    return validate_result(result, request)


class FailedSignInFlow:
    def __init__(self, impact, configuration_version, *, window=None):
        integer(configuration_version, 1, 2_147_483_647)
        self.impact, self.configuration_version = impact, configuration_version
        self.window = deepcopy(window)

    def admit(self, start, end, *, actor=None):
        owner, now = self.impact, self.impact.clock()
        if not owner.enabled:
            raise CyberReviewDenied("Audit-derived UC-01 runtime is disabled")
        if actor is not None:
            canonical_guid(actor)
        first, last = utc(start), utc(end)
        if self.window and (first, last) != (utc(self.window["start"]), utc(self.window["end"])):
            raise CyberReviewDenied("Only the explicitly selected historical UC-01 window is admitted")
        if not now - timedelta(days=30) <= first < last <= now or last - first > timedelta(minutes=10):
            raise ValueError("A bounded historical HMI detection window within 30 days is required")
        findings = finding_records(owner.evidence.historical_window(
            UTILITY, "audit", first.isoformat(), last.isoformat(), now.isoformat()),
            owner.review.workspace, first, last, now)
        if self.window and len(findings) > 1:
            raise SourceUnavailable("The bounded historical UC-01 run admits at most one finding")

        def enqueue(document):
            document["visibility"] = {
                "status": "uc01-audit-window-read", "observedAt": now.isoformat(),
                "windowStart": first.isoformat(), "windowEnd": last.isoformat(), "findings": len(findings),
                "details": ["A successful selected query is not proof of complete auditing or no attack."],
            }
            for finding in findings:
                event_ids = {item["eventId"] for item in finding["records"]}
                if any(event_ids.intersection(item["eventId"] for item in case["sourceFinding"]["records"])
                       for case in document["cases"].values() if case.get("sourceKind") == KIND):
                    continue
                case_id = str(uuid.uuid5(uuid.NAMESPACE_URL,
                    f"smwtarget/{UTILITY}/{KIND}/{owner.review.workspace}/{finding['records'][0]['eventId']}"))
                if case_id in document["cases"]:
                    raise ValueError("Detector case identity collision")
                message_id = "security-" + uuid.uuid5(uuid.NAMESPACE_URL, case_id).hex
                document["cases"][case_id] = {
                    "id": case_id, "utilityId": UTILITY, "sourceKind": KIND,
                    "sourceFinding": deepcopy(finding), "sourceEvidenceSha256": configuration_digest(finding),
                    "configurationVersion": self.configuration_version, "taskId": None,
                    "initialNotificationId": message_id, "assessmentAdmission": "pending-context",
                    "admission": {"kind": "delegated-submitter" if actor else "configured-worker",
                                  "actorId": actor, "admittedAt": now.isoformat()},
                }
                document["notifications"][message_id] = {
                    "kind": "cybersecurity-initial", "sourceKind": KIND, "messageId": message_id,
                    "utilityId": UTILITY, "caseId": case_id, "recipient": RECIPIENT,
                    "status": "pending", "attempts": 0, "lease": None, "severity": "medium",
                    "createdAt": now.isoformat(),
                    "summary": f"{len(finding['records'])} distinct failed local HMI sign-ins within five minutes. "
                               "Suspicious access, not established compromise or plant impact. "
                               "Historical plant assessment is pending; Perception is optional, not required.",
                }
        return owner.store.mutate(UTILITY, enqueue)

    def monitor(self):
        owner = self.impact
        if not owner.enabled or owner.monitoring_assessor is None:
            raise CyberReviewDenied("Monitoring Agent signal intake is not enabled/configured")
        for case in owner.store.read(UTILITY)["cases"].values():
            if (case.get("sourceKind") != KIND or case["taskId"] is not None
                    or not owner.case_allowed({"cases": {case["id"]: case}}, case["id"])
                    or case.get("monitoringAssessment", {}).get("status") in MONITORING_HELD):
                continue
            try:
                joined = owner.review.context.read_signal_context(UTILITY, case["configurationVersion"])
                owner.review.configuration(case["configurationVersion"])
                if configuration_digest(case["sourceFinding"]) != case["sourceEvidenceSha256"]:
                    raise CyberReviewDenied("Original failed-login evidence changed")
                binding = configuration_digest(joined)
            except EXPECTED_FAILURES as error:
                LOG.warning("Monitoring Agent signal context unavailable: %s", type(error).__name__)
                def unavailable(document):
                    current = document["cases"][case["id"]]
                    if (current["taskId"] is None
                            and current.get("monitoringAssessment", {}).get("status") not in MONITORING_HELD):
                        current["monitoringAssessment"] = {
                            "status": "context-unavailable", "error": type(error).__name__}
                owner.store.mutate(UTILITY, unavailable)
                continue
            token, now = str(uuid.uuid4()), owner.clock()
            day = now.date().isoformat()
            def reserve(document):
                current = document["cases"][case["id"]]
                if (current["taskId"] is not None
                        or configuration_digest(current["sourceFinding"]) != case["sourceEvidenceSha256"]
                        or current.get("monitoringAssessment", {}).get("status") in MONITORING_HELD):
                    return
                if document["assessmentDays"].get(day, 0) >= DAILY_ASSESSMENT_LIMIT:
                    current["monitoringAssessment"] = {"status": "daily-assessment-cap-reached"}
                    return
                document["assessmentDays"][day] = document["assessmentDays"].get(day, 0) + 1
                current["monitoringAssessment"] = {
                    "status": "running", "reservation": token, "bindingSha256": binding,
                    "agentName": "target-monitoring", "agentVersion": owner.monitoring_assessor.agent_version,
                    "utilityIQ": {
                        "source": joined["utilityIQ"]["source"],
                        "configurationVersion": joined["utilityIQ"]["configurationVersion"],
                        "configurationSha256": joined["utilityIQ"]["configurationSha256"],
                        "contextVersion": joined["utilityIQ"]["context"]["version"],
                        "contextSha256": joined["utilityIQ"]["contentSha256"],
                        "knowledgeStatus": joined["utilityIQ"]["knowledgeStatus"],
                        "documents": [{
                            "documentId": item["documentId"], "version": item["version"], "status": item["status"],
                            "contentSha256": item["document"]["contentSha256"] if item["document"] else None,
                        } for item in joined["utilityIQ"]["knowledge"]],
                    },
                    "startedAt": now.isoformat(), "assessmentScope": "failed-login-security-signal-only"}
            saved = owner.store.mutate(UTILITY, reserve)
            if saved["cases"][case["id"]].get("monitoringAssessment", {}).get("reservation") != token:
                continue
            result, status, error_name = None, "completed", None
            try:
                if not owner.work_active():
                    raise CyberReviewDenied("Activation expired before Monitoring inference")
                result = owner.monitoring_assessor.evaluate_signal(deepcopy(case["sourceFinding"]), joined)
                current = owner.store.read(UTILITY)["cases"][case["id"]]
                if (configuration_digest(current["sourceFinding"]) != case["sourceEvidenceSha256"]
                        or configuration_digest(owner.review.context.read_signal_context(
                            UTILITY, case["configurationVersion"])) != binding):
                    raise CyberReviewDenied("Signal/context changed during Monitoring Agent assessment")
                owner.review.configuration(case["configurationVersion"])
            except EXPECTED_FAILURES as error:
                status = "stale" if isinstance(error, CyberReviewDenied) else "unknown"
                result, error_name = None, type(error).__name__
                LOG.warning("Monitoring Agent signal result held: %s", error_name)
            def finish(document):
                assessment = document["cases"][case["id"]].get("monitoringAssessment", {})
                if assessment.get("reservation") == token:
                    assessment.update(status=status, result=result, error=error_name,
                                      finishedAt=owner.clock().isoformat())
            owner.store.mutate(UTILITY, finish)
            return

    def enqueue_assessments(self):
        owner = self.impact
        if not owner.enabled:
            raise CyberReviewDenied("Audit-derived UC-01 runtime is disabled")
        for case in owner.store.read(UTILITY)["cases"].values():
            if (case.get("sourceKind") != KIND or case["taskId"] is not None
                    or not owner.case_allowed({"cases": {case["id"]: case}}, case["id"])):
                continue
            if (owner.monitoring_assessor is not None
                    and case.get("monitoringAssessment", {}).get("status") != "completed"):
                owner.store.mutate(UTILITY, lambda document: document["cases"][case["id"]].update(
                    assessmentAdmission="waiting-monitoring-agent"))
                continue
            try:
                offer = owner.review.configuration(case["configurationVersion"])
                joined = None
                mode = owner.failed_signin_assessment_mode
                if mode == "pinned-foundry-agent":
                    joined = owner.review.context.read_followup_context(UTILITY, case["configurationVersion"])
                elif owner.monitoring_assessor is not None:
                    joined = owner.review.context.read_signal_context(UTILITY, case["configurationVersion"])
                if (owner.monitoring_assessor is not None
                        and configuration_digest({key: value for key, value in joined.items()
                                                  if key != "operatorGuidance"})
                        != case["monitoringAssessment"]["bindingSha256"]):
                    raise CyberReviewDenied("Monitoring Agent context binding changed before plant assessment")
                followup = {"assessmentMode": mode}
                if mode == "pinned-foundry-agent":
                    if owner.assessor is None or owner.monitoring_assessor is None:
                        raise CyberReviewDenied("Pinned signal and follow-up agents are both required")
                    followup.update(agentVersion=owner.assessor.agent_version,
                                    followupContextSha256=configuration_digest(joined))
                    if owner.review_incomplete_history:
                        followup["incompleteHistoryAgentVersion"] = owner.assessor.incomplete_history_agent_version
                binding = {key: value for key, value in offer.items() if key not in ("utilityId", "assets")}
                packet = {"activityStart": case["sourceFinding"]["activityStart"],
                          "activityEnd": case["sourceFinding"]["activityEnd"],
                          "assetIds": [asset["id"] for asset in offer["assets"]],
                          "configurationVersion": case["configurationVersion"], "binding": binding,
                          "sourceFinding": deepcopy(case["sourceFinding"])}
                digest = configuration_digest(packet)
                task_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{KIND}/{case['id']}/{digest}"))
            except EXPECTED_FAILURES as error:
                LOG.warning("UC-01 context admission unavailable: %s", type(error).__name__)
                def unavailable(document):
                    current = document["cases"][case["id"]]
                    if current["taskId"] is None:
                        current.update(assessmentAdmission="context-unavailable", admissionError=type(error).__name__)
                owner.store.mutate(UTILITY, unavailable)
                continue
            def enqueue(document):
                current = document["cases"][case["id"]]
                if current["taskId"] is not None:
                    return
                if (owner.monitoring_assessor is not None
                        and (current.get("monitoringAssessment", {}).get("status") != "completed"
                             or current["monitoringAssessment"]["bindingSha256"]
                             != case["monitoringAssessment"]["bindingSha256"])):
                    current["assessmentAdmission"] = "waiting-monitoring-agent"
                    return
                current.update(taskId=task_id, assessmentAdmission="admitted", assessmentPacket=packet)
                current.pop("admissionError", None)
                document["tasks"][task_id] = {
                    "id": task_id, "kind": KIND, "caseId": case["id"], "reportVersion": None,
                    "packetSha256": digest, "sourceBindingSha256": configuration_digest(binding), "binding": binding,
                    "dispatchedAt": owner.clock().isoformat(), "status": "pending", "attempts": 0,
                    "lease": None, "reservation": None, "result": None, "error": None, **followup,
                }
            try:
                owner.store.mutate(UTILITY, enqueue)
            except WorkflowCapacity:
                LOG.warning("UC-01 task admission held at capacity; existing work must continue")
                owner.store.mutate(UTILITY, lambda document: document["cases"][case["id"]].update(
                    assessmentAdmission="capacity-held"))
                return

    def handoff(self, task):
        owner = self.impact
        case = owner.store.read_existing(UTILITY)["cases"][task["caseId"]]
        packet = case["assessmentPacket"]
        offer = owner.review.configuration(case["configurationVersion"])
        current_binding = {key: value for key, value in offer.items() if key not in ("utilityId", "assets")}
        if (case.get("sourceKind") != KIND or case["utilityId"] != UTILITY or case["taskId"] != task["id"]
                or configuration_digest(case["sourceFinding"]) != case["sourceEvidenceSha256"]
                or packet["sourceFinding"] != case["sourceFinding"]
                or packet["assetIds"] != [asset["id"] for asset in offer["assets"]]
                or packet["binding"] != current_binding
                or configuration_digest(current_binding) != task["sourceBindingSha256"]
                or configuration_digest(packet) != task["packetSha256"]):
            raise CyberReviewDenied("Audit-derived finding or published context binding changed")
        if task.get("assessmentMode") == "pinned-foundry-agent":
            try:
                context_hash = configuration_digest(owner.review.context.read_followup_context(
                    UTILITY, case["configurationVersion"]))
            except EXPECTED_FAILURES as error:
                raise CyberReviewDenied("Follow-up context/procedures cannot be revalidated") from error
            if (owner.failed_signin_assessment_mode != "pinned-foundry-agent"
                    or owner.assessor is None or owner.assessor.agent_version != task["agentVersion"]
                    or "incompleteHistoryAgentVersion" in task
                    and owner.assessor.incomplete_history_agent_version != task["incompleteHistoryAgentVersion"]
                    or context_hash != task["followupContextSha256"]):
                raise CyberReviewDenied("Pinned follow-up agent or reviewed context/procedures changed")
        return {"caseId": case["id"], "reportVersion": None, "packet": deepcopy(packet),
                "handoff": {"packetSha256": task["packetSha256"]}}

    def status(self, *, include_advisory=True):
        document = self.impact.store.read_existing(UTILITY)
        cases = []
        for case in document["cases"].values():
            if case.get("sourceKind") != KIND:
                continue
            item = deepcopy(case)
            item.pop("assessmentPacket", None)
            monitoring = item.get("monitoringAssessment")
            if monitoring:
                monitoring.pop("reservation", None)
                if monitoring["status"] == "completed":
                    try:
                        self.impact.review.configuration(case["configurationVersion"])
                        if (configuration_digest(case["sourceFinding"]) != case["sourceEvidenceSha256"]
                                or configuration_digest(self.impact.review.context.read_signal_context(
                                    UTILITY, case["configurationVersion"])) != monitoring["bindingSha256"]):
                            raise CyberReviewDenied("Monitoring Agent signal/context binding changed")
                    except EXPECTED_FAILURES:
                        monitoring.update(result=None, visibility="stale-context-result-suppressed")
            task = deepcopy(document["tasks"].get(case["taskId"]))
            if task:
                for key in ("responseCoordination", "exposureAssessment"):
                    if include_advisory and task.get(key):
                        agents = self.impact.agentic_agents
                        item[key] = agents.public_status(task, key) if agents is not None else {
                            "status": "disabled", "result": None,
                            "visibility": "agent-not-configured-result-suppressed"}
                    task.pop(key, None)
                if task.get("operatorCoaching"):
                    if self.impact.operator_coach is not None:
                        item["operatorCoaching"] = self.impact.operator_coach.public_status(task)
                    else:
                        item["operatorCoaching"] = {"status": "disabled", "result": None,
                                                   "visibility": "coach-not-configured-result-suppressed"}
                    task.pop("operatorCoaching")
                task.pop("lease", None)
                try:
                    self.handoff(task)
                except CyberReviewDenied:
                    task.update(result=None, visibility="stale-context-result-suppressed")
            item["assessment"] = task
            item["notifications"] = [
                {key: deepcopy(value) for key, value in entry.items() if key not in ("recipient", "lease", "pollLease")}
                for entry in document["notifications"].values() if entry["caseId"] == case["id"]]
            if task and task.get("visibility"):
                for entry in item["notifications"]:
                    if entry["kind"] == "utility-impact-final":
                        entry.pop("summary", None)
                        entry["visibility"] = task["visibility"]
            if not include_advisory:
                cases.append(item)
                continue
            source_assets = sorted({record["sourceAssetId"] for record in case["sourceFinding"]["records"]})
            saved_iq = (task or {}).get("result", {}).get("utilityIQ") if (task or {}).get("result") else None
            try:
                if saved_iq is not None and not (task or {}).get("visibility"):
                    from .monitoring_context import case_display_context
                    item["displayContext"] = case_display_context(
                        UTILITY, case["id"], case["configurationVersion"], source_assets, saved_iq)
                    try:
                        reader = getattr(self.impact.review.context, "read_case_display_context", None)
                        if reader is None:
                            raise CyberReviewDenied("Case display context reader is not configured")
                        supplement = reader(
                            UTILITY, case["id"], case["configurationVersion"], source_assets)
                        display = item["displayContext"]
                        display["utilityName"] = supplement["utilityName"]
                        display["publishedAt"] = supplement["publishedAt"]
                        display["supplementedFromPublishedVersion"] = True
                        saved_assets = {asset["id"] for asset in display["entities"]}
                        display["supplementedAssetIds"] = [
                            asset["id"] for asset in supplement["entities"] if asset["id"] not in saved_assets]
                        display["entities"].extend(asset for asset in supplement["entities"]
                                                   if asset["id"] not in saved_assets)
                        display["tagMappings"].extend(tag for tag in supplement["tagMappings"]
                                                      if tag["entity"] in display["supplementedAssetIds"])
                        display["missingAssetIds"] = [
                            asset for asset in display["missingAssetIds"]
                            if not any(entity["id"] == asset for entity in display["entities"])]
                    except EXPECTED_FAILURES as error:
                        LOG.warning("UC-01 display supplement unavailable: %s", type(error).__name__)
                        item["displayContext"]["supplementUnavailable"] = type(error).__name__
                else:
                    reader = getattr(self.impact.review.context, "read_case_display_context", None)
                    if reader is None:
                        raise CyberReviewDenied("Case display context reader is not configured")
                    item["displayContext"] = reader(
                        UTILITY, case["id"], case["configurationVersion"], source_assets)
            except EXPECTED_FAILURES as error:
                LOG.warning("UC-01 display context unavailable: %s", type(error).__name__)
                item["displayContext"] = {"utilityId": UTILITY, "caseId": case["id"],
                                          "status": "unavailable",
                                          "reason": "Reviewed Utility IQ context could not be read for this exact published version.",
                                          "errorType": type(error).__name__}
            cases.append(item)
        return {"utilityId": UTILITY, "sourceKind": KIND, "enabled": self.impact.enabled,
                "notificationsEnabled": self.impact.notifications_enabled, "cases": cases,
                "visibility": deepcopy(document["visibility"]),
                "deliveryNote": "Submission/service success is not proof of recipient delivery."}
