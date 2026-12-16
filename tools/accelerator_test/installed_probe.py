"""Fixed diagnostic operations executed in memory against installed production modules."""
import hashlib
import json
from pathlib import Path


def execute(request):
    import importlib
    import os
    from target.evidence import UTILITY
    from target.evidence_api import from_environment
    from target.monitoring_contract import evidence_gaps
    from target.monitoring_state import PrivateWorkflowContainer
    from target.utility_config import configuration_digest

    installed = {
        name: hashlib.sha256(Path(importlib.import_module("target." + name).__file__)
                             .read_text().encode()).hexdigest()
        for name in request["sourceHashes"]
    }
    if installed != request["sourceHashes"]:
        raise RuntimeError("Installed production modules differ from the tested source")
    app = from_environment()
    runtime = app.config["MONITORING_RUNTIME"]
    impact = app.config["CYBER_IMPACT_RUNTIME"]
    if (runtime.enabled or runtime.thread is not None or impact.enabled
            or impact.workflow.notifications_enabled):
        raise RuntimeError("Harness requires paused workers and notifications")
    reader = app.config["IQ_READ_PROVIDER"]
    context = reader.context
    selected = context.configurations.read(UTILITY)["publishedVersion"]
    if selected is None or runtime.assessor is None:
        raise RuntimeError("Published configuration and installed pinned assessor required")
    binding = context.read_binding(UTILITY, selected)
    if not binding["context"]["approvalVerified"]:
        raise RuntimeError("Published context is not reviewed")
    if request["operation"] == "inspect":
        return {
            "configurationVersion": selected, "policy": binding["configuration"]["configuration"],
            "configurationSha256": binding["configuration"]["contentSha256"],
            "approvedContext": True, "agentVersion": runtime.assessor.agent_version,
            "sourceHashes": installed,
        }
    if request["operation"] != "assess" or selected != request["configurationVersion"]:
        raise ValueError("Known operation and unchanged published selection required")
    if binding["configuration"]["contentSha256"] != request["configurationSha256"]:
        raise RuntimeError("Published policy changed after generation")

    def fingerprints():
        result = {"configuration": configuration_digest(context.configurations.container.operation("GET", UTILITY))}
        for name in ("workflow", "cyber-impact", "cyber-review", "response-coordinator", "procedure-library"):
            container = PrivateWorkflowContainer(os.environ["EVIDENCE_IQ_COSMOS_ENDPOINT"],
                                                 reader.evidence.credential, document_id=name)
            try:
                value = container.operation("GET", UTILITY)
            except KeyError:
                value = None
            result[name] = configuration_digest(value)
        return result

    before = fingerprints()
    joined = context.read(UTILITY, selected)
    policy, evaluation = joined["configuration"]["configuration"], joined["evaluation"]
    expected = set(request["processEventIds"])
    observed = {item["provenance"]["recordId"] for item in evaluation["observations"]}
    if observed != expected:
        raise RuntimeError("Assessment window is missing generated records or includes another run/source; no assessment submitted")
    gaps = evidence_gaps(evaluation, policy)
    if gaps or joined["mappingGaps"] or joined["sourceErrors"] or policy["monitoring"]["maintenanceNote"]:
        raise RuntimeError("Real context is not ready for a complete process assessment: " + json.dumps(gaps))
    assets = sorted(asset["id"] for asset in policy["assets"])
    package = reader.read(UTILITY, selected, assets, ["process", "health"],
                          evaluation["windowStart"], evaluation["windowEnd"])
    if package["status"] != "available" or package["gaps"] or package["sourceErrors"]:
        raise RuntimeError("Actual IQ package is partial; no normal-operation pass")
    result = runtime.assessor.evaluate(joined)
    after = fingerprints()
    if before != after:
        raise RuntimeError("Diagnostic assessment unexpectedly changed persisted configuration/workflow state")
    return {
        "runId": request["runId"], "result": result,
        "passed": result["outcome"] == "no-concern",
        "configurationVersion": selected, "configurationSha256": request["configurationSha256"],
        "agentVersion": runtime.assessor.agent_version, "sourceHashes": installed,
        "evaluation": evaluation, "iq": package,
        "before": before, "after": after, "workflowRecordsUnchanged": True,
        "assessmentMode": "Installed FoundryAssessor.evaluate; scheduler and case workflow not exercised",
        "securityAssessmentPerformed": False, "emailSent": False,
    }
