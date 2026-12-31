"""Opt-in worker lifecycle and concern-only reader; never turns on from an HTTP query."""
from datetime import datetime, timezone
import logging
import re
import threading

from azure.core.exceptions import AzureError

from .evidence import UTILITY
from .monitoring_email import AcsEmailSender, RECIPIENT
from .monitoring_foundry import FoundryAssessor
from .monitoring_decision import DecisionAssessor
from .monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer
from .monitoring_workflow import MonitoringWorkflow
from .utility_scope import UTILITY_SYNC, admitted_utility

LOG = logging.getLogger(__name__)


class RuntimeContext:
    def __init__(self, source, recipient):
        self.source, self.recipient, self.workspace = source, recipient, source.workspace

    def read(self, utility, version):
        joined = self.source.read(utility, version)
        policy = joined["configuration"]["configuration"]
        if (policy["monitoring"]["enabled"]
                and policy["notifications"]["recipients"] != [self.recipient]):
            raise RuntimeError("Published recipients differ from the single approved deployment recipient")
        return joined


class MonitoringRuntime:
    def __init__(self, configuration, cosmos_endpoint, credential, context, *, iq_reader=None, clock=None,
                 utility=UTILITY):
        self.utility = admitted_utility(utility)
        if utility == UTILITY_SYNC and (getattr(context, "utility", None) != utility
                                       or "sentinelStorageAccount" in configuration):
            raise ValueError("Utility-Sync requires its own context and has no admitted demo Sentinel source")
        expected = {"enabled", "configurationVersion", "agentEndpoint", "agentVersion",
                    "emailEndpoint", "senderAddress", "recipient"}
        optional = {"pollSeconds", "notificationsEnabled", "sentinelStorageAccount", "scheduledEnabled", "citationEncoding",
                    "assessmentInterface", "decisionPolicySha256"}
        decision = isinstance(configuration, dict) and configuration.get("assessmentInterface") == "microsoft-decision-v1"
        if (not isinstance(configuration, dict) or set(configuration) - optional != expected
                or type(configuration["enabled"]) is not bool
                or type(configuration["configurationVersion"]) is not int
                or not 0 <= configuration["configurationVersion"] <= 2_147_483_647
                or configuration["recipient"] != RECIPIENT
                or not isinstance(configuration["agentVersion"], str)
                or configuration["agentVersion"] != "" and not re.fullmatch(r"[1-9][0-9]{0,8}", configuration["agentVersion"])
                or configuration.get("assessmentInterface", "foundry-responses") not in ("foundry-responses", "microsoft-decision-v1")
                or decision and (configuration["agentVersion"] != ""
                                 or not isinstance(configuration.get("decisionPolicySha256"), str)
                                 or not re.fullmatch(r"[a-f0-9]{64}", configuration.get("decisionPolicySha256", "")))
                or not decision and "decisionPolicySha256" in configuration
                or configuration["enabled"] and (not configuration["configurationVersion"]
                                                  or not decision and not configuration["agentVersion"])
                or type(configuration.get("pollSeconds", 15)) is not int
                or not 5 <= configuration.get("pollSeconds", 15) <= 60
                or type(configuration.get("notificationsEnabled", False)) is not bool
                or type(configuration.get("scheduledEnabled", True)) is not bool
                or configuration.get("citationEncoding", "original-id") not in ("original-id", "observation-index-v1")
                or not configuration.get("scheduledEnabled", True) and not configuration.get("sentinelStorageAccount")
                or configuration.get("notificationsEnabled", False) and not configuration["enabled"]
                or context is None):
            raise ValueError("Explicit scoped runtime, reviewed-version selection and pinned agent required for activation")
        self.enabled, self.configuration_version = configuration["enabled"], configuration["configurationVersion"]
        self.scheduled_enabled = configuration.get("scheduledEnabled", True)
        self.poll_seconds = configuration.get("pollSeconds", 15)
        self.notifications_enabled = configuration.get("notificationsEnabled", False)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.stopping, self.thread, self.error = threading.Event(), None, None
        store = CosmosWorkflowStore(PrivateWorkflowContainer(cosmos_endpoint, credential), [self.utility])
        self.store = store
        self.sender = AcsEmailSender(configuration["emailEndpoint"], credential,
                                     sender_address=configuration["senderAddress"], recipient=RECIPIENT,
                                     utility=self.utility)
        self.workflow = None
        self.assessor = None
        self.sentinel_source = None
        self.followup = None
        if "sentinelStorageAccount" in configuration:
            from .sentinel_monitoring import SentinelMonitoringSource

            self.sentinel_source = SentinelMonitoringSource(configuration["sentinelStorageAccount"], credential)
        if configuration["agentVersion"] or decision:
            assessor = (DecisionAssessor(configuration["agentEndpoint"], credential,
                                         workspace=context.workspace, iq_reader=iq_reader,
                                         utility=self.utility,
                                         policy_sha256=configuration["decisionPolicySha256"],
                                         citation_encoding=configuration.get("citationEncoding", "original-id"))
                        if decision else FoundryAssessor(configuration["agentEndpoint"], credential,
                                        agent_version=configuration["agentVersion"], workspace=context.workspace,
                                        utility=self.utility,
                                        iq_reader=iq_reader,
                                        citation_encoding=configuration.get("citationEncoding", "original-id")))
            self.assessor = assessor
            if self.configuration_version:
                self.workflow = MonitoringWorkflow(
                    store, RuntimeContext(context, RECIPIENT), assessor, utility=self.utility,
                    configuration_version=self.configuration_version, recipient=RECIPIENT, clock=self.clock,
                    sentinel_source=self.sentinel_source, scheduled=configuration.get("scheduledEnabled", True))

    def start(self):
        if not self.enabled:
            return
        if self.stopping.is_set():
            raise RuntimeError("A stopped Monitoring runtime requires a new configured instance")
        if self.thread is not None:
            raise RuntimeError("Monitoring worker already started")
        self.thread = threading.Thread(target=self._run, name="target-monitoring", daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                LOG.warning("Monitoring shutdown will rely on durable leases for an in-flight operation")

    def tick_once(self):
        if not self.enabled or self.workflow is None:
            raise RuntimeError("Monitoring is paused; an HTTP reader cannot activate it")
        if self.stopping.is_set():
            raise RuntimeError("Monitoring worker is stopping")
        result = self.workflow.tick()
        if (self.notifications_enabled and not self.stopping.is_set()
                and result["status"] != "disabled"):
            self.workflow.deliver(self.sender)
            self.workflow.poll(self.sender)
        if self.followup is not None and not self.stopping.is_set() and result["status"] != "disabled":
            self.followup.tick()
        return result

    def _run(self):
        while not self.stopping.is_set():
            try:
                self.tick_once()
                self.error = None
            except (RuntimeError, AzureError, OSError, ValueError, KeyError, TypeError):
                self.error = "Scheduler or persisted state unavailable; no complete-coverage claim."
                LOG.exception("Monitoring tick failed; no substituted evaluation or automatic resend")
            self.stopping.wait(self.poll_seconds)

    def history(self, utility, *, include_cases=False):
        if utility != self.utility:
            raise ValueError("History is outside the configured utility scope")
        from .monitoring_history import snapshot
        return snapshot(self.store.read_existing(utility), utility, self.clock(), include_cases=include_cases)

    def signals(self, utility, minutes):
        if utility != self.utility or type(minutes) is not int or minutes not in (15, 30, 60):
            raise ValueError("Only assigned utility and last 15/30/60 minutes are admitted")
        body = {"schemaVersion": "1", "utilityId": self.utility, "windowMinutes": minutes,
                "generatedAt": self.clock().isoformat(), "concerns": [], "securityFindings": [],
                "worker": {
                    "enabled": self.enabled, "configurationVersion": self.configuration_version,
                    "running": self.thread is not None and self.thread.is_alive(),
                    "stopping": self.stopping.is_set(), "pollSeconds": self.poll_seconds,
                    "notificationsEnabled": self.notifications_enabled,
                },
                "visibility": {"status": "paused", "summary":
                    "Monitoring is paused. Select an independently published policy and reviewed context/procedure sources "
                    "before activating a version-pinned runtime. No automated evaluations or notifications are running."}}
        if self.sentinel_source is not None:
            body["worker"].update(scheduledEnabled=self.scheduled_enabled, sentinelEventsEnabled=self.enabled)
            if not self.enabled:
                body["visibility"]["summary"] += " Sentinel-triggered Monitoring is also paused; saved work remains queued."
        if self.workflow is None:
            return body

        raw = self.workflow.signals(utility, minutes)
        if raw["utilityId"] != utility or raw["minutes"] != minutes:
            raise ValueError("Persisted signals scope differs")
        summary = f"Monitoring visibility: {raw['visibility']['status'].replace('-', ' ')}. {raw['summary']}"
        if not self.enabled:
            summary = "Monitoring paused; retained concerns only. " + summary
        elif self.error:
            summary = self.error + " " + summary
        elif self.thread is None or not self.thread.is_alive():
            summary = "Scheduler is not running. Retained concerns are not proof of current coverage. " + summary
        body["visibility"] = {**raw["visibility"], "summary": summary}
        body["securityFindings"] = raw.get("securityFindings", [])
        notifications = {entry["messageId"]: entry for entry in raw["notifications"]}
        for signal in raw["signals"]:
            if (signal["utilityId"] != utility or signal["kind"] != "potential-concern"
                    or signal["incidentStatus"] != "not-confirmed"):
                raise ValueError("Only authorized preliminary concerns belong in Signals")
            receipt = notifications.get(signal.get("notificationId"), {})
            service = receipt.get("serviceStatus")
            if service in ("Failed", "Canceled"):
                delivery = "Email service reported failure; automatic resend is held for review."
            elif service == "Succeeded":
                delivery = "Email service send operation succeeded; recipient delivery is unverified."
            elif receipt.get("held"):
                delivery = "Email receipt is uncertain; automatic resend is held for review."
            elif receipt.get("pollExhausted"):
                delivery = "Receipt checks exhausted; recipient delivery is unverified."
            else:
                delivery = "No confirmed recipient delivery. Submitted does not mean delivered."
            body["concerns"].append({
                "id": signal["id"], "severity": signal["severity"], "summary": signal["summary"],
                "firstSeenAt": signal["firstObservedAt"], "lastSeenAt": signal["lastObservedAt"],
                "evidence": signal["references"], "notificationStatus": signal["notificationStatus"],
                "notificationSummary": delivery,
            })
            if self.utility == UTILITY_SYNC:
                body["concerns"][-1]["utilityId"] = utility
                if self.followup is not None:
                    body["concerns"][-1]["followup"] = self.followup.snapshot(signal["id"])["followup"]
        return body

    def assessments(self, utility, event_ids):
        if utility != self.utility or not isinstance(event_ids, set) or not 1 <= len(event_ids) <= 6:
            raise ValueError("A bounded selected utility/run EventId set is required")
        if self.workflow is None:
            return []
        from .case_handoff import canonical_guid
        for value in event_ids:
            canonical_guid(value)
        document = self.workflow.store.read_existing(utility)
        results = []
        for task in document["tasks"].values():
            assessment = task.get("assessment")
            if (task["status"] != "completed" or not assessment
                    or assessment["utilityId"] != utility or assessment["evaluationId"] != task["id"]):
                continue
            references = [row for row in task.get("sourceReferences", []) if
                          row["provenance"]["workspaceId"] == self.workflow.context_provider.workspace
                          and row["provenance"]["table"] == "TargetEvidence_CL"
                          and row["provenance"]["recordId"] in event_ids]
            if references:
                results.append({
                    "taskId": task["id"], "outcome": assessment["outcome"],
                    "configurationVersion": task["configurationVersion"], "completedAt": task["completedAt"],
                    "sourceReferences": references, "modelReceipt": task.get("modelReceipt"),
                    "scope": "Persisted assessment cites selected run; it may include other actual inputs.",
                })
        return results
