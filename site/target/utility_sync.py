"""Utility-Sync adapters on shared lab resources, never a copy of demo state."""
from .evidence_query import MonitorEvidence
from .iq import CosmosContext
from .monitoring_context import MonitoringContext
from .monitoring_runtime import MonitoringRuntime
from .monitoring_state import PrivateWorkflowContainer
from .iq_read import UnifiedIQReader
from .synthetic_data import PrivateSyntheticUploader, SyntheticData
from .utility_config import fields, integer
from .utility_scope import UTILITY_SYNC


def create_services(configuration, *, settings, endpoint, credential, configurations, contexts,
                    monitoring_binding, ingestion_binding, followup_binding):
    fields(configuration, "configurationVersion monitoring synthetic followup")
    edition = integer(configuration["configurationVersion"], 1, 2_147_483_647)
    if not isinstance(configuration["monitoring"], dict) or not isinstance(configuration["synthetic"], dict):
        raise ValueError("Exact separate Utility-Sync runtime/ingestion bindings required")
    runtime, ingestion = configuration["monitoring"], configuration["synthetic"]
    if runtime.get("configurationVersion") != edition or ingestion.get("configurationVersion") != edition:
        raise ValueError("Utility-Sync processing and generation must select its same published version")
    shared = ("agentEndpoint", "agentVersion", "emailEndpoint", "senderAddress", "recipient",
              "assessmentInterface", "decisionPolicySha256", "citationEncoding")
    if (not isinstance(monitoring_binding, dict) or not isinstance(ingestion_binding, dict)
            or any(runtime.get(key) != monitoring_binding.get(key) for key in shared)
            or any(ingestion.get(key) != ingestion_binding.get(key) for key in ("endpoint", "ruleId"))
            or "sentinelStorageAccount" in runtime
            or runtime.get("scheduledEnabled") is not True):
        raise ValueError("Utility-Sync must reuse existing reviewed model/email/ingestion resources, without demo Sentinel")
    evidence = MonitorEvidence(settings.workspace, credential, utility=UTILITY_SYNC)
    context = MonitoringContext(
        UTILITY_SYNC, settings.workspace, configurations, CosmosContext(contexts, utility=UTILITY_SYNC), evidence)
    if context.read_binding(UTILITY_SYNC, edition)["context"]["approvalVerified"] is not True:
        raise ValueError("Utility-Sync requires its own independently published and explicitly reviewed context")
    iq = UnifiedIQReader(context, evidence)
    monitoring = MonitoringRuntime(runtime, endpoint, credential, context, iq_reader=iq, utility=UTILITY_SYNC)
    if (not isinstance(followup_binding, dict) or any(
            followup_binding.get(key) != runtime.get(key)
            for key in ("agentEndpoint", "emailEndpoint", "senderAddress", "recipient"))):
        raise ValueError("Existing immutable advisory agent versions are required; no new model deployment")
    from .monitoring_followup_agents import (
        PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor,
    )
    from .sync_followup import SyncFollowup
    classes = (PlantAssessmentAssessor, OperationalCoachAssessor, FollowupCoordinatorAssessor, FollowupExposureAssessor)
    pin_names = ("historicalAgentVersion", "coachAgentVersion", "coordinatorAgentVersion", "exposureAgentVersion")
    stage_names = ("historical", "operatorCoach", "responseCoordinator", "exposureAssessment")
    models = {
        key: model(runtime["agentEndpoint"], credential, agent_version=followup_binding[pin],
                   workspace=settings.workspace, utility=UTILITY_SYNC, iq_reader=iq if key == "historical" else None)
        for key, model, pin in zip(stage_names, classes, pin_names)
    }
    monitoring.followup = SyncFollowup(
        configuration["followup"], monitoring.workflow, context, evidence, models, clock=monitoring.clock)
    synthetic = SyntheticData(
        PrivateWorkflowContainer(endpoint, credential, document_id="synthetic-tests"),
        configurations, PrivateSyntheticUploader(ingestion, credential), evidence, edition,
        utility=UTILITY_SYNC, assessment_reader=monitoring.assessments, downstream=lambda: {
            "monitoringEnabled": monitoring.enabled and monitoring.scheduled_enabled,
            "notificationsEnabled": monitoring.notifications_enabled,
        })
    return {"evidence": evidence, "context": context, "iq": iq, "monitoring": monitoring, "synthetic": synthetic,
            "followup": monitoring.followup}
