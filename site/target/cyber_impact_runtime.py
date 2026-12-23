"""Opt-in cyber-impact worker. HTTP reads never start it or admit a task."""
from datetime import datetime, timedelta, timezone
import logging
import re
import threading

from .cyber_impact import CyberImpact
from .cyber_impact_foundry import CyberImpactAssessor
from .evidence import UTILITY, utc
from .monitoring_email import AcsEmailSender, RECIPIENT
from .monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer
from .monitoring_workflow import EXPECTED_FAILURES
from .operator_coach import OperatorCoach, OperatorCoachAssessor
from .utility_config import fields, integer

LOG = logging.getLogger(__name__)


class CyberImpactRuntime:
    def __init__(self, configuration, endpoint, credential, review, evidence, *,
                 clock=None, monitoring_assessor=None):
        expected = {"enabled", "notificationsEnabled", "agentEndpoint", "agentVersion",
                    "emailEndpoint", "senderAddress", "recipient"}
        if (not isinstance(configuration, dict)
                or not expected <= set(configuration)
                or set(configuration) - expected - {
                    "failedSignInConfigurationVersion", "failedSignInWindow", "failedSignInAssessmentMode",
                    "operatorCoachEnabled", "operatorCoachAgentVersion", "agenticFollowup",
                    "reviewIncompleteHistory", "incompleteHistoryAgentVersion", "savedResultsReadback"}
                or type(configuration["enabled"]) is not bool
                or type(configuration["notificationsEnabled"]) is not bool
                or configuration["recipient"] != RECIPIENT
                or configuration["notificationsEnabled"] and not configuration["enabled"]):
            raise ValueError("Exact explicit cyber-impact runtime and separate notification enablement required")
        selected_version = configuration.get("failedSignInConfigurationVersion", 0)
        assessment_mode = configuration.get("failedSignInAssessmentMode", "deterministic-configured-limits")
        if assessment_mode not in ("deterministic-configured-limits", "pinned-foundry-agent"):
            raise ValueError("An explicit supported failed-login assessment mode is required")
        if assessment_mode == "pinned-foundry-agent" and (not selected_version or not configuration["agentVersion"]):
            raise ValueError("Agentic failed-login follow-up requires a published policy and pinned impact agent")
        if type(selected_version) is not int or not 0 <= selected_version <= 2_147_483_647:
            raise ValueError("An explicit published version or zero-disabled UC-01 admission is required")
        coach_enabled = configuration.get("operatorCoachEnabled", False)
        coach_version = configuration.get("operatorCoachAgentVersion", "")
        if (type(coach_enabled) is not bool or not isinstance(coach_version, str)
                or coach_enabled and (not selected_version or not coach_version)):
            raise ValueError("Operator Coach requires its own explicit gate, immutable version and UC-01 policy")
        if configuration["enabled"] and selected_version and monitoring_assessor is None:
            raise ValueError("Failed-login runtime requires a pinned Monitoring Agent; deterministic bypass is not allowed")
        self.failed_signin_window = configuration.get("failedSignInWindow")
        if self.failed_signin_window is not None:
            window = self.failed_signin_window
            if (not selected_version or not isinstance(window, dict) or set(window) != {"start", "end"}
                    or not 0 < (utc(window["end"]) - utc(window["start"])).total_seconds() <= 600):
                raise ValueError("The fixed UC-01 historical window must be explicit and at most ten minutes")
        automatic = configuration.get("agenticFollowup")
        readback = configuration.get("savedResultsReadback", False)
        if (type(readback) is not bool
                or readback and (not selected_version or assessment_mode != "pinned-foundry-agent")):
            raise ValueError("Saved-result readback requires explicit published policy and pinned agent configuration")
        review_incomplete = configuration.get("reviewIncompleteHistory", False)
        incomplete_version = configuration.get("incompleteHistoryAgentVersion", "")
        if (type(review_incomplete) is not bool
                or review_incomplete and not (automatic and automatic.get("enabled") is True)):
            raise ValueError("Incomplete-history review requires explicitly bounded automatic follow-up")
        if (not isinstance(incomplete_version, str)
                or incomplete_version and (not re.fullmatch(r"[1-9][0-9]{0,8}", incomplete_version)
                                           or incomplete_version == configuration["agentVersion"])
                or review_incomplete and not incomplete_version):
            raise ValueError("Incomplete-history review requires its own immutable gap-only agent version")
        if automatic is not None:
            fields(automatic, "enabled coordinatorAgentVersion exposureAgentVersion dailyLimit activationWindow")
            integer(automatic["dailyLimit"], 1, 128)
            if type(automatic["enabled"]) is not bool:
                raise ValueError("Explicit automatic advisory enablement required")
            if automatic["enabled"]:
                if (not (configuration["enabled"] or readback) or not selected_version or not coach_enabled
                        or assessment_mode != "pinned-foundry-agent" or self.failed_signin_window is not None):
                    raise ValueError("Automatic advice requires rolling agentic UC-01 and explicitly enabled Coach")
                for name in ("coordinatorAgentVersion", "exposureAgentVersion"):
                    if (not isinstance(automatic[name], str)
                            or not re.fullmatch(r"[1-9][0-9]{0,8}", automatic[name])):
                        raise ValueError("Separate immutable automatic advisory agent pins required")
                window = automatic["activationWindow"]
                fields(window, "start end")
                if not 0 < (utc(window["end"]) - utc(window["start"])).total_seconds() <= 3600:
                    raise ValueError("Automatic demo activation must be explicitly bounded to at most one hour")
            elif (automatic["coordinatorAgentVersion"] != "" or automatic["exposureAgentVersion"] != ""
                  or automatic["activationWindow"] is not None):
                raise ValueError("Disabled automatic advice cannot carry active pins or an activation window")
        self.enabled = configuration["enabled"]
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.stopping, self.thread, self.error = threading.Event(), None, None
        store = CosmosWorkflowStore(PrivateWorkflowContainer(endpoint, credential, document_id="cyber-impact"),
                                    [UTILITY], document_id="cyber-impact")
        assessor = sender = None
        if self.enabled or readback:
            if configuration["agentVersion"] or not selected_version:
                assessor = CyberImpactAssessor(configuration["agentEndpoint"], credential,
                                               agent_version=configuration["agentVersion"], workspace=review.workspace,
                                               incomplete_history_agent_version=incomplete_version)
        if self.enabled:
            if configuration["notificationsEnabled"]:
                sender = AcsEmailSender(configuration["emailEndpoint"], credential,
                                         sender_address=configuration["senderAddress"], recipient=RECIPIENT)
        self.sender = sender
        self.workflow = CyberImpact(store, review, evidence, assessor, enabled=self.enabled,
                                   notifications_enabled=configuration["notificationsEnabled"], clock=self.clock,
                                   failed_signin_assessment_mode=assessment_mode,
                                   review_incomplete_history=review_incomplete)
        self.workflow.monitoring_assessor = monitoring_assessor
        if coach_enabled and (self.enabled or readback):
            self.workflow.operator_coach = OperatorCoach(self.workflow, OperatorCoachAssessor(
                configuration["agentEndpoint"], credential, agent_version=coach_version,
                workspace=review.workspace), enabled=True, signal_only=bool(automatic and automatic["enabled"]))
        if selected_version:
            from .failed_signins import FailedSignInFlow
            self.workflow.failed_signins = FailedSignInFlow(self.workflow, selected_version,
                                                           window=self.failed_signin_window)
        if automatic and automatic["enabled"]:
            from .case_advisory_agents import CaseAdvisoryAgents
            from .exposure_assessor import ExposureAssessor
            from .response_coordinator_foundry import ResponseCoordinatorAssessor
            self.workflow.activation_window = automatic["activationWindow"].copy()
            self.workflow.agentic_agents = CaseAdvisoryAgents(
                self.workflow,
                ResponseCoordinatorAssessor(configuration["agentEndpoint"], credential,
                    agent_version=automatic["coordinatorAgentVersion"], workspace=review.workspace),
                ExposureAssessor(configuration["agentEndpoint"], credential,
                    agent_version=automatic["exposureAgentVersion"], workspace=review.workspace),
                daily_limit=automatic["dailyLimit"])
        if self.enabled and configuration["notificationsEnabled"] and assessor is not None:
            from .cyber_incident import CyberIncidentRouter, SentinelIncidentSource
            self.workflow.initial_router = CyberIncidentRouter(
                store, SentinelIncidentSource(credential, clock=self.clock), clock=self.clock, recipient=RECIPIENT)

    def initial_notification(self, case_id, actor):
        return self.workflow.initial_notification(case_id, actor)

    def start(self):
        if not self.enabled:
            return
        if self.thread is not None:
            raise RuntimeError("Cyber-impact worker already started")
        self.thread = threading.Thread(target=self._run, name="target-cyber-impact", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def tick_once(self):
        if not self.enabled:
            return {"status": "disabled"}
        activation = self.workflow.activation_window
        now = self.clock()
        if activation and not utc(activation["start"]) < now < utc(activation["end"]):
            return {"status": "outside-activation-window"}
        coaching = None
        if self.workflow.failed_signins is not None:
            now = self.clock()
            window = self.failed_signin_window or {
                "start": (now - timedelta(minutes=10)).isoformat(), "end": now.isoformat()}
            if activation:
                window["start"] = max(utc(window["start"]), utc(activation["start"])).isoformat()
            try:
                self.workflow.failed_signins.admit(window["start"], window["end"])
            except EXPECTED_FAILURES as error:
                LOG.exception("UC-01 audit admission failed; existing admitted outboxes remain independent")
                self.workflow.store.mutate(UTILITY, lambda document: document.update(visibility={
                    "status": "uc01-admission-unavailable", "observedAt": now.isoformat(),
                    "details": [type(error).__name__]}))
            if self.workflow.monitoring_assessor is not None:
                self.workflow.failed_signins.monitor()
            self.workflow.failed_signins.enqueue_assessments()
            if self.sender is not None:
                self.workflow.deliver(self.sender)
            if self.workflow.agentic_agents is not None and self.workflow.operator_coach is not None:
                coaching = self.workflow.operator_coach.tick()
        result = self.workflow.tick()
        if self.workflow.operator_coach is not None:
            result = {**result, "operatorCoach": coaching if coaching is not None else self.workflow.operator_coach.tick()}
        if self.workflow.agentic_agents is not None:
            result = {**result, "agenticFollowup": self.workflow.agentic_agents.tick()}
        if self.sender is not None:
            self.workflow.deliver(self.sender)
            self.workflow.poll(self.sender)
        return result

    def _run(self):
        while not self.stopping.is_set():
            try:
                self.tick_once()
                self.error = None
            except EXPECTED_FAILURES:
                self.error = "Historical task/source unavailable; no fallback verdict or automatic unknown-call retry."
                LOG.exception("Cyber-impact worker failed")
            self.stopping.wait(15)
