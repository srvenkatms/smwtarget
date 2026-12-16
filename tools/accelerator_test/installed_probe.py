"""Fixed diagnostic operations executed in memory against installed production modules."""
import hashlib
from pathlib import Path


def verify_evidence(request, joined, package):
    """Admit only the selected real evidence condition, never a substituted answer."""
    from target.monitoring_contract import evidence_gaps

    scenario = request["scenario"]
    if scenario not in ("normal", "gap"):
        raise ValueError("Unknown assessment scenario")
    policy, evaluation = joined["configuration"]["configuration"], joined["evaluation"]
    expected = set(request["processEventIds"])
    observed = {item["provenance"]["recordId"] for item in evaluation["observations"]}
    if (len(expected) != (3 if scenario == "normal" else 0) or observed != expected
            or joined["coverage"]["returnedProcessRecords"] != len(expected)):
        raise RuntimeError("Assessment window differs from this run's required process records")
    if (joined["mappingGaps"] or joined["sourceErrors"] or policy["monitoring"]["maintenanceNote"]
            or package["sourceErrors"] or any(source["truncated"] for source in package["coverage"])):
        raise RuntimeError("Unexpected mapping, source, maintenance or truncation gap")
    health = package["evidence"]["health"]
    health_ids = {record["eventId"] for record in health}
    if (len(health) != 3 or len(health_ids) != 3 or health_ids != set(request["healthEventIds"])
            or any(record["kind"] != "hmi-health" or record["freshness"] != "fresh"
                   or record["delivery"] != "timely" for record in health)):
        raise RuntimeError("This run's exact fresh HMI health records are required")
    gaps = evidence_gaps(evaluation, policy)
    if scenario == "normal":
        if gaps or package["status"] != "available" or package["gaps"]:
            raise RuntimeError("Actual process/IQ context is partial; no normal-operation pass")
    else:
        missing = {("reading-missing", asset["id"], limit["tag"])
                   for asset in policy["assets"] for limit in asset["limits"]}
        actual = {(gap["code"], gap["assetId"], gap["tag"]) for gap in gaps}
        coverage = {source["source"]: source for source in package["coverage"]}
        if (not missing or actual != missing or len(gaps) != len(missing)
                or evaluation["observations"] or package["observations"] or package["evidence"]["process"]
                or package["status"] != "partial"
                or package["gaps"] != [{"source": "process", "code": "no-records-in-window"}]
                or coverage["process"]["status"] != "no-records-in-window"
                or coverage["process"]["returnedRecords"] != 0
                or coverage["health"]["status"] != "records-returned"):
            raise RuntimeError("Only missing plant readings with present HMI health are expected")
    return gaps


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
    missing = request["scenario"] == "gap"
    result = runtime.assessor.evaluate(joined)
    after = fingerprints()
    if before != after:
        raise RuntimeError("Diagnostic assessment unexpectedly changed persisted configuration/workflow state")
    return {
        "runId": request["runId"], "result": result,
        "passed": result["outcome"] == ("insufficient-evidence" if missing else "no-concern")
                  and result["gaps"] == gaps,
        "configurationVersion": selected, "configurationSha256": request["configurationSha256"],
        "agentVersion": runtime.assessor.agent_version, "sourceHashes": installed,
        "evaluation": evaluation, "iq": package,
        "before": before, "after": after, "workflowRecordsUnchanged": True,
        "assessmentMode": ("Installed FoundryAssessor.evaluate; production missing-evidence gate; no Foundry model call"
                           if missing else "Installed FoundryAssessor.evaluate; scheduler and case workflow not exercised"),
        "modelInvocationPerformed": not missing,
        "evidenceGate": {"processObservations": len(evaluation["observations"]),
                         "processRecords": joined["coverage"]["returnedProcessRecords"],
                         "healthRecords": len(package["evidence"]["health"]), "derivedGaps": gaps},
        "securityAssessmentPerformed": False, "emailSent": False,
    }
