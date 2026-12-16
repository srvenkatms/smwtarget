"""Fixed diagnostic operations executed in memory against installed production modules."""
import hashlib
from pathlib import Path


def verify_evidence(request, joined, package):
    """Verify new records without filtering existing evidence out of the real IQ context."""
    from target.monitoring_contract import evidence_gaps

    scenario = request["scenario"]
    if scenario not in ("normal", "gap"):
        raise ValueError("Unknown assessment scenario")
    policy, evaluation = joined["configuration"]["configuration"], joined["evaluation"]
    expected = set(request["processEventIds"])
    observed = {item["provenance"]["recordId"] for item in evaluation["observations"]}
    iq_process = {record["eventId"] for record in package["evidence"]["process"]}
    if (len(expected) != (3 if scenario == "normal" else 0) or not expected <= observed
            or not expected <= iq_process or joined["coverage"]["returnedProcessRecords"] < len(observed)):
        raise RuntimeError("This run's generated process records are missing from the actual assessment/IQ context")
    if (joined["mappingGaps"] or joined["sourceErrors"] or policy["monitoring"]["maintenanceNote"]
            or package["sourceErrors"] or any(source["truncated"] for source in package["coverage"])):
        raise RuntimeError("Unexpected mapping, source, maintenance or truncation gap")
    health = package["evidence"]["health"]
    health_ids = {record["eventId"] for record in health}
    expected_health = set(request["healthEventIds"])
    generated_health = [record for record in health if record["eventId"] in expected_health]
    if (len(expected_health) != 3 or len(health_ids) != len(health) or not expected_health <= health_ids
            or any(record["kind"] != "hmi-health" or record["freshness"] != "fresh"
                   or record["delivery"] != "timely" for record in generated_health)):
        raise RuntimeError("This run's three fresh HMI health records must be present in IQ")
    return evidence_gaps(evaluation, policy)


def outcome_expectation(scenario, evaluation, result):
    expected = "insufficient-evidence" if scenario == "gap" else "no-concern"
    if scenario == "gap" and evaluation["observations"]:
        return {
            "expectedOutcome": expected, "status": "context-dependent",
            "reason": "No new plant readings were generated, but existing plant readings are in the assessment window. "
                      "This is not an isolated missing-readings assertion; the actual evidence determines the outcome.",
        }
    return {"expectedOutcome": expected, "status": "met" if result["outcome"] == expected else "not-met",
            "reason": "Compared the actual validated outcome with the generated scenario's expectation."}


def execute(request):
    import importlib
    import os
    from target.evidence import UTILITY
    from target.evidence_api import from_environment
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
    assets = sorted(asset["id"] for asset in policy["assets"])
    package = reader.read(UTILITY, selected, assets, ["process", "health"],
                          evaluation["windowStart"], evaluation["windowEnd"])
    gaps = verify_evidence(request, joined, package)
    model_invoked = not gaps and joined["context"]["approvalVerified"] is True
    result = runtime.assessor.evaluate(joined)
    if result["gaps"] != gaps:
        raise RuntimeError("Actual result did not preserve the production-derived evidence gaps")
    expectation = outcome_expectation(request["scenario"], evaluation, result)
    after = fingerprints()
    if before != after:
        raise RuntimeError("Diagnostic assessment unexpectedly changed persisted configuration/workflow state")
    return {
        "runId": request["runId"], "result": result,
        "passed": None if expectation["status"] == "context-dependent" else expectation["status"] == "met",
        "expectation": expectation,
        "configurationVersion": selected, "configurationSha256": request["configurationSha256"],
        "agentVersion": runtime.assessor.agent_version, "sourceHashes": installed,
        "evaluation": evaluation, "iq": package,
        "before": before, "after": after, "workflowRecordsUnchanged": True,
        "assessmentMode": ("Installed FoundryAssessor.evaluate; production evidence gate; no Foundry model call"
                           if not model_invoked else "Installed FoundryAssessor.evaluate with existing IQ history; scheduler/case workflow not exercised"),
        "modelInvocationPerformed": model_invoked,
        "evidenceContext": {
            "generatedProcessRecords": len(request["processEventIds"]),
            "generatedHealthRecords": len(request["healthEventIds"]),
            "existingProcessRecords": joined["coverage"]["returnedProcessRecords"] - len(request["processEventIds"]),
            "existingHealthRecords": len(package["evidence"]["health"]) - len(request["healthEventIds"]),
            "assessedProcessRecords": joined["coverage"]["returnedProcessRecords"],
            "assessedHealthRecords": len(package["evidence"]["health"]),
        },
        "evidenceGate": {"processObservations": len(evaluation["observations"]),
                         "processRecords": joined["coverage"]["returnedProcessRecords"],
                         "healthRecords": len(package["evidence"]["health"]), "derivedGaps": gaps},
        "securityAssessmentPerformed": False, "emailSent": False,
    }
