"""Opt-in cyber-impact worker. HTTP reads never start it or admit a task."""
from datetime import datetime, timezone
import logging
import threading

from .cyber_impact import CyberImpact
from .cyber_impact_foundry import CyberImpactAssessor
from .evidence import UTILITY
from .monitoring_email import AcsEmailSender, RECIPIENT
from .monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer
from .monitoring_workflow import EXPECTED_FAILURES

LOG = logging.getLogger(__name__)


class CyberImpactRuntime:
    def __init__(self, configuration, endpoint, credential, review, evidence, *, clock=None):
        expected = {"enabled", "notificationsEnabled", "agentEndpoint", "agentVersion",
                    "emailEndpoint", "senderAddress", "recipient"}
        if (not isinstance(configuration, dict) or set(configuration) != expected
                or type(configuration["enabled"]) is not bool
                or type(configuration["notificationsEnabled"]) is not bool
                or configuration["recipient"] != RECIPIENT
                or configuration["notificationsEnabled"] and not configuration["enabled"]):
            raise ValueError("Exact explicit cyber-impact runtime and separate notification enablement required")
        self.enabled = configuration["enabled"]
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.stopping, self.thread, self.error = threading.Event(), None, None
        store = CosmosWorkflowStore(PrivateWorkflowContainer(endpoint, credential, document_id="cyber-impact"),
                                    [UTILITY], document_id="cyber-impact")
        assessor = sender = None
        if self.enabled:
            assessor = CyberImpactAssessor(configuration["agentEndpoint"], credential,
                                           agent_version=configuration["agentVersion"], workspace=review.workspace)
            if configuration["notificationsEnabled"]:
                sender = AcsEmailSender(configuration["emailEndpoint"], credential,
                                         sender_address=configuration["senderAddress"], recipient=RECIPIENT)
        self.sender = sender
        self.workflow = CyberImpact(store, review, evidence, assessor, enabled=self.enabled,
                                   notifications_enabled=configuration["notificationsEnabled"], clock=self.clock)
        if self.enabled and configuration["notificationsEnabled"]:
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
        result = self.workflow.tick()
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
