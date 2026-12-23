"""Fixed diagnostic operations executed in memory against installed production modules."""
import hashlib
from pathlib import Path


def assessor_binding(assessor):
    if getattr(assessor, "model_deployment", None) is not None:
        return {"assessmentInterface": "microsoft-decision-v1", "agentVersion": None,
                "modelDeployment": assessor.model_deployment, "policySha256": assessor.policy_sha256}
    return {"assessmentInterface": "foundry-responses", "agentVersion": assessor.agent_version}


def workflow_readiness(binding):
    from target.monitoring_email import RECIPIENT

    if binding["policy"]["monitoring"]["enabled"] is not True:
        raise RuntimeError("The published policy disables Monitoring; an explicitly approved enabled version is required")
    if binding["policy"]["notifications"]["recipients"] != [RECIPIENT]:
        raise RuntimeError("The published policy must retain the single approved test recipient")
    state = binding["workflowReadiness"]
    if not state["senderConfigured"]:
        raise RuntimeError("The existing approved application email sender is not configured")
    if (str(binding["configurationVersion"]) in state["scheduler"]
            or any(task["status"] not in ("completed", "expired") for task in state["tasks"])
            or any(item["status"] in ("pending", "not-configured", "failed", "sending")
                   or (item["status"] == "submitted" and item.get("serviceStatus") != "Succeeded")
                   for item in state["notifications"])):
        raise RuntimeError("One-shot workflow test requires a newly selected policy with no unrelated active tasks or sendable outboxes")


def execute_workflow(runtime, reader, joined, request, store):
    from copy import deepcopy
    from datetime import datetime, timezone
    import time
    from target.monitoring_email import RECIPIENT
    from target.monitoring_workflow import MonitoringWorkflow
    from target.utility_config import configuration_digest

    before = store.read_existing(joined["utilityId"])
    if configuration_digest(before) != request["workflowStateSha256"]:
        raise RuntimeError("Workflow changed after preflight; no case or email test was started")

    class SnapshotContext:
        workspace = reader.context.workspace

        def read(self, utility, version):
            if utility != joined["utilityId"] or version != request["configurationVersion"]:
                raise ValueError("The real evidence snapshot is bound to the approved utility and policy")
            return deepcopy(joined)

    class RecordedAssessor:
        result = None
        evaluation = None
        scope_error = None

        def evaluate(self, actual):
            if self.evaluation is not None:
                raise RuntimeError("Only one assessment is authorized")
            self.evaluation = deepcopy(actual["evaluation"])
            self.result = runtime.assessor.evaluate(actual)
            if self.result["outcome"] == "potential-concern":
                cited = set(self.result["evidenceIds"])
                limits = {(asset["id"], limit["tag"]): limit
                          for asset in actual["configuration"]["configuration"]["assets"] for limit in asset["limits"]}
                if any(item["assetId"] != "tank-01" or item["tag"] != "ClResidual"
                       or item["value"] >= limits[item["assetId"], item["tag"]]["minimum"]
                       for item in self.evaluation["observations"] if item["id"] in cited):
                    self.scope_error = "Actual citations would create additional or different case groups; held before case creation"
                    raise RuntimeError(self.scope_error)
            return self.result

    assessor = RecordedAssessor()
    workflow = MonitoringWorkflow(store, SnapshotContext(), assessor, utility=joined["utilityId"],
                                  configuration_version=request["configurationVersion"], recipient=RECIPIENT)
    tick = workflow.tick()
    saved = store.read_existing(joined["utilityId"])
    cases = [item for key, item in saved["cases"].items() if key not in before["cases"]]
    notifications = [item for key, item in saved["notifications"].items() if key not in before["notifications"]]
    events = [{"stage": "workflow-recorded", "at": datetime.now(timezone.utc).isoformat()}]
    result = {"taskId": tick["taskId"], "tickStatus": tick["status"], "cases": cases,
              "notifications": notifications, "events": events, "emailSubmitted": False,
              "recipientDelivery": "unverified", "delivery": None, "error": None,
              "store": "CosmosDB/target/monitoring-workflow/workflow"}
    unchanged = all(saved[collection].get(key) == value
                    for collection in ("tasks", "cases", "notifications", "followUps")
                    for key, value in before[collection].items())
    task = saved["tasks"].get(tick["taskId"], {})
    if (not unchanged or tick["status"] != "potential-concern" or task.get("status") != "completed"
            or len(cases) != 1 or len(notifications) != 1
            or cases[0]["assetId"] != "tank-01" or cases[0]["tag"] != "ClResidual"
            or cases[0]["condition"] != "below-minimum"
            or notifications[0]["concernId"] != cases[0]["id"]
            or len(set(saved["tasks"]) - set(before["tasks"])) != 1):
        result["error"] = (assessor.scope_error or
                           "One bounded low-chlorine case/outbox was not committed as expected; no email attempted")
    else:
        sent = workflow.deliver(runtime.sender)
        events.append({"stage": "email-submission-recorded", "at": datetime.now(timezone.utc).isoformat()})
        if sent["messageId"] != notifications[0]["messageId"]:
            raise RuntimeError("Notification consumer selected an unexpected outbox; inspect durable state")
        for attempt in range(3):
            entry = store.read_existing(joined["utilityId"])["notifications"][sent["messageId"]]
            if (entry["status"] != "submitted" or entry.get("serviceStatus") in
                    ("Succeeded", "Failed", "Canceled", "unknown") or entry.get("held") or entry.get("pollExhausted")):
                break
            if attempt:
                time.sleep(10)
            polled = workflow.poll(runtime.sender)
            if polled["messageId"] != sent["messageId"]:
                raise RuntimeError("Status consumer selected an unexpected outbox; inspect durable state")
        entry = store.read_existing(joined["utilityId"])["notifications"][sent["messageId"]]
        result["notifications"] = [entry]
        result["delivery"] = {key: entry[key] for key in
                              ("messageId", "operationId", "status", "serviceStatus", "pollAttempts", "held")
                              if key in entry}
        result["emailSubmitted"] = entry["status"] == "submitted" and bool(entry.get("operationId"))
        if not result["emailSubmitted"] or entry.get("serviceStatus") != "Succeeded":
            result["error"] = "Email service acceptance is failed, uncertain or incomplete; no automatic resend"
        events.append({"stage": "email-status-recorded", "at": datetime.now(timezone.utc).isoformat()})
    result["modelInvocationPerformed"] = assessor.evaluation is not None
    return result, assessor.result, assessor.evaluation


def verify_evidence(request, joined, package):
    """Verify new records without filtering existing evidence out of the real IQ context."""
    from target.monitoring_contract import evidence_gaps

    scenario = request["scenario"]
    if scenario not in ("normal", "gap", "concern"):
        raise ValueError("Unknown assessment scenario")
    policy, evaluation = joined["configuration"]["configuration"], joined["evaluation"]
    expected = set(request["processEventIds"])
    observed = {item["provenance"]["recordId"] for item in evaluation["observations"]}
    iq_process = {record["eventId"] for record in package["evidence"]["process"]}
    if (len(expected) != (0 if scenario == "gap" else 3) or not expected <= observed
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
    expected = {"gap": "insufficient-evidence", "normal": "no-concern", "concern": "potential-concern"}[scenario]
    if scenario == "gap" and evaluation["observations"]:
        return {
            "expectedOutcome": expected, "status": "context-dependent",
            "reason": "No new plant readings were generated, but existing plant readings are in the assessment window. "
                      "This is not an isolated missing-readings assertion; the actual evidence determines the outcome.",
        }
    return {"expectedOutcome": expected, "status": "met" if result["outcome"] == expected else "not-met",
            "reason": "Compared the actual validated outcome with the generated scenario's expectation."}


def diagnose_failed_historical_request(service, projection, request):
    """One separately authorized provider diagnostic; never reopen or accept case findings."""
    import http.client
    import json
    import re
    import ssl
    import uuid
    from target.case_handoff import unique_fields
    from target.evidence import invalid_constant
    from target.monitoring_foundry import ERROR_CODES, FoundryAssessor, REQUEST_ID
    from target.monitoring_iq import MAX_TRANSCRIPT_BYTES
    from target.utility_config import configuration_digest, encoded

    authorization = request.get("authorization")
    if (str(uuid.UUID(request["diagnosticId"])) != request["diagnosticId"]
            or not isinstance(authorization, dict) or set(authorization) != {"reference", "reason"}
            or any(not isinstance(authorization[key], str) or not authorization[key].strip()
                   or len(authorization[key].encode()) > limit
                   for key, limit in (("reference", 512), ("reason", 1000)))
            or projection["status"] != "held-unknown"
            or projection["followUpSha256"] != request.get("followUpSha256")):
        raise ValueError("A separate bounded diagnostic authorization and exact held record are required")
    follow = projection["followUp"]
    stage, correction = follow["stages"]["historical"], follow["historicalCorrection"]
    raw = correction["requestJson"]
    body = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
    digest = configuration_digest(body)
    model = service.models["historical"]
    if (not isinstance(model, FoundryAssessor) or len(raw.encode()) > MAX_TRANSCRIPT_BYTES
            or hashlib.sha256(raw.encode()).hexdigest() != digest
            or digest != correction["execution"]["inputSha256"]
            or digest != stage["modelCallTrace"][-1]["inputSha256"]
            or stage["actualModelCalls"] != 3 or len(stage["modelCallTrace"]) != 3
            or stage["modelCallTrace"][-1]["error"] != "Foundry assessment returned HTTP 400"
            or stage["modelCallTrace"][-1]["responseId"] is not None
            or set(follow["stages"]) != {"historical"}
            or body["store"] is not False or body["tool_choice"] != "none"
            or body["agent_reference"] != {"type": "agent_reference",
                "name": "target-plant-assessment", "version": model.agent_version}):
        raise ValueError("Only the exact persisted failed corrective request is admitted")
    repaired = request.get("repairOutputFormat", False)
    if type(repaired) is not bool:
        raise ValueError("Explicit diagnostic mode required")
    if repaired:
        from copy import deepcopy
        packet = json.loads(follow["evidencePacketJson"], parse_constant=invalid_constant,
                            object_pairs_hook=unique_fields)
        expected = deepcopy(body)
        del expected["text"]
        rejected = follow["stages"]["historical"]["untrustedRejectedResponse"]
        actual_response = (json.loads(rejected["responseJson"]) if rejected.get("responseJson")
                           else rejected["response"])
        for item in expected["input"]:
            if item.get("role") == "assistant":
                item.clear()
                item.update(deepcopy(actual_response["output"][0]))
            elif "role" in item:
                item.update(type="message", content=[{"type": "input_text", "text": item["content"]}])
        digest = configuration_digest(expected)
        if digest != request.get("expectedRepairedSha256"):
            raise ValueError("The diagnostic must match the exact independently prepared repaired request")
        raw = encoded(expected)
    connection = http.client.HTTPSConnection(model.host, timeout=60, context=ssl.create_default_context())
    try:
        connection.connect()
        token = model.credential.get_token("https://ai.azure.com/.default").token
        connection.request("POST", model.path + "/openai/v1/responses", body=raw.encode(),
                           headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        reply = connection.getresponse()
        result = {"diagnosticId": request["diagnosticId"], "inputSha256": digest,
                  "httpStatus": reply.status, "requestId": None,
                  "caseMutation": False, "resultAccepted": False, "submittedRequests": 1,
                  "repairOutputFormat": repaired}
        for header in ("x-ms-request-id", "apim-request-id", "x-request-id"):
            candidate = reply.getheader(header)
            if isinstance(candidate, str) and REQUEST_ID.fullmatch(candidate):
                result["requestId"] = candidate
                break
        response = reply.read(64001 if reply.status == 200 else 4097)
        if len(response) > (64000 if reply.status == 200 else 4096):
            raise RuntimeError("Provider diagnostic exceeded its response bound; do not repeat")
        document = json.loads(response, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        if reply.status == 200:
            result.update(responseId=document["id"], responseSha256=configuration_digest(document))
            if repaired:
                candidate = model._validated_response(document, packet, True)
                result.update(candidateValidation="passed", candidateOutcome=candidate["outcome"])
        else:
            error = document.get("error", {})
            message = error.get("message", "")
            if not isinstance(message, str) or len(message) > 2000:
                raise ValueError("Provider diagnostic message exceeds its private diagnostic bound")
            safe = {"user", "assistant", "developer", "system", "none", "auto", "function",
                    "json_schema", "monitoring_plant_correction", "target-plant-assessment",
                    "None", "null", "message", "input_text", "output_text"}
            supported = message.partition("Supported values are:")[2]
            safe.update(value for value in re.findall(r"'([^']*)'", supported)
                        if re.fullmatch(r"[a-z_]{1,64}", value))

            def fields(value):
                if isinstance(value, dict):
                    safe.update(value)
                    for child in value.values():
                        fields(child)
                elif isinstance(value, list):
                    for child in value:
                        fields(child)

            fields(body)
            message = re.sub(r"""(['"])(.*?)\1""",
                             lambda match: match[0] if match[2] in safe else "'[redacted]'", message)
            message = re.sub(r"[A-Za-z0-9_=-]{64,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "[redacted]", message)
            parameter = error.get("param")
            if (not isinstance(parameter, str) or len(parameter) > 160
                    or not re.fullmatch(r"[A-Za-z0-9_.\[\]]+", parameter)
                    or not set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", parameter)) <= safe):
                parameter = None
            codes = ERROR_CODES | {"invalid_value", "invalid_type", "unsupported_parameter", "invalid_json_schema"}
            result.update(errorCode=error.get("code") if error.get("code") in codes else None,
                          parameter=parameter,
                          diagnosticMessage=message)
        return result
    finally:
        connection.close()


def execute_existing_followup(app, store, request, installed):
    """Call the installed continuation; never replay Monitoring or impersonate a reviewer."""
    import os
    import json
    import re
    from target.evidence import UTILITY
    from target.monitoring_followup import KNOWN_PROTOCOL_FAILURE_SHA256
    from target.monitoring_state import PrivateWorkflowContainer
    from target.utility_config import configuration_digest

    case_id = request.get("caseId")
    if case_id != "e9b29284-9750-5e46-8af0-ae1f841fc9d9":
        raise ValueError("Only the existing low-chlorine case is admitted")
    service = app.config.get("MONITORING_FOLLOWUP")
    if service is None:
        raise RuntimeError("The bounded installed continuation is not configured")

    def protected():
        reader = app.config["IQ_READ_PROVIDER"]
        credential = reader.evidence.credential
        result = {"configuration": configuration_digest(reader.context.configurations.container.operation("GET", UTILITY))}
        for name in ("cyber-impact", "cyber-review", "response-coordinator", "procedure-library"):
            container = PrivateWorkflowContainer(os.environ["EVIDENCE_IQ_COSMOS_ENDPOINT"],
                                                 credential, document_id=name)
            try:
                document = container.operation("GET", UTILITY)
            except KeyError:
                document = None
            result[name] = configuration_digest(document)
        return result

    def followup_keys(state, projection):
        explicit = projection.get("followUp") or {}
        return {key for key, value in state["followUps"].items()
                if key == explicit.get("id") or value.get("caseId") == case_id or value.get("concernId") == case_id}

    before_protected = protected()
    before = store.read_existing(UTILITY)
    projection = service.read()
    if projection["caseId"] != case_id or projection["utilityId"] != UTILITY:
        raise ValueError("Installed continuation differs from the original case")
    selected_before = followup_keys(before, projection)
    operation = request["operation"]
    diagnostic = None
    if operation != "followup-read":
        if not selected_before and before["followUps"]:
            raise RuntimeError("The original pending follow-up is not unambiguously associated; no call submitted")
        if (projection["workflowRevision"] != request["expectedRevision"]
                or projection["sourceSha256"] != request["sourceSha256"]):
            raise RuntimeError("Case changed after preflight; no continuation submitted")
        if operation == "followup-diagnose":
            diagnostic = diagnose_failed_historical_request(service, projection, request)
        elif operation == "followup-run":
            service.run(request["expectedRevision"], request["sourceSha256"])
        elif operation in ("followup-recover", "followup-correct", "followup-repair", "followup-finalize"):
            authorization = request.get("authorization")
            if (request.get("followUpSha256") != projection.get("followUpSha256")
                    or not isinstance(authorization, dict)
                    or set(authorization) != {"reference", "reason"}):
                raise ValueError("Exact original-attempt hash and explicit task authorization required")
            authorize = {
                "followup-recover": "authorize_recovery",
                "followup-correct": "authorize_historical_correction",
                "followup-repair": "authorize_protocol_repair",
                "followup-finalize": "finalize_completed",
            }[operation]
            getattr(service, authorize)(
                request["expectedRevision"], request["sourceSha256"], request["followUpSha256"],
                authorization_reference=authorization["reference"], reason=authorization["reason"])
        elif operation == "followup-notify":
            service.notify(request["expectedRevision"], request["sourceSha256"], request["findingsSha256"])
        else:
            raise ValueError("No machine review or arbitrary continuation operation is admitted")
        projection = service.read()
    after = store.read_existing(UTILITY)
    after_protected = protected()
    if diagnostic is not None and before != after:
        raise RuntimeError("Workflow changed during the diagnostic; do not repeat or accept its response")
    followup = projection.get("followUp") or {}
    selected = selected_before | followup_keys(after, projection)
    notification_id = (followup.get("notification") or {}).get("messageId")
    preserved = (
        all(before[key] == after[key] for key in ("tasks", "cases", "scheduler"))
        and all(after["notifications"].get(key) == value for key, value in before["notifications"].items()
                if key != notification_id)
        and all(after["followUps"].get(key) == value for key, value in before["followUps"].items()
                if key not in selected)
        and set(after["followUps"]) - set(before["followUps"]) <= selected
        and set(after["notifications"]) - set(before["notifications"]) <= {notification_id}
    )
    if before_protected != after_protected or not preserved:
        raise RuntimeError("A protected record changed; inspect durable state without replay or notification")
    calls = []
    pins = json.loads(os.environ["EVIDENCE_MONITORING_FOLLOWUP"])
    roles = {
        "historical": ("target-plant-assessment", "historicalAgentVersion"),
        "operatorCoach": ("target-operator-coach", "coachAgentVersion"),
        "responseCoordinator": ("target-response-coordinator", "coordinatorAgentVersion"),
        "exposureAssessment": ("target-exposure-assessor", "exposureAgentVersion"),
    }
    for name, (agent, version_key) in roles.items():
        stage = followup.get("stages", {}).get(name, {})
        trace = stage.get("modelCallTrace", [])
        returned = [item["responseId"] for item in trace
                    if item.get("status") == "returned" and isinstance(item.get("responseId"), str)]
        model_calls = stage.get("actualModelCalls")
        if model_calls is None:
            model_calls = sum(item.get("attempted") is True for item in trace)
        iq_reads = len(stage.get("toolTrace", []))
        called = (stage.get("agentInvoked") is True and stage.get("skipped") is False
                  and stage.get("agentName") == agent and stage.get("agentVersion") == pins[version_key]
                  and bool(returned))
        repair = followup.get("historicalProtocolRepair") or {}
        execution = repair.get("execution") or {}
        accounted_fourth = (
            repair.get("heldAttemptSha256") == KNOWN_PROTOCOL_FAILURE_SHA256
            and execution.get("status") == "returned-valid" and execution.get("modelCallOrdinal") == 4
            and len(trace) == 4 and trace[2].get("status") == "held-unknown"
            and trace[2].get("responseId") is None
            and execution.get("inputSha256") == (repair.get("authorization") or {}).get("inputSha256")
            == trace[-1].get("inputSha256"))
        invoked = (called and stage.get("status") == "completed"
                   and stage.get("skipped") is False and type(model_calls) is int
                   and ((2 <= model_calls <= 3 or model_calls == 4 and accounted_fourth)
                        and 1 <= iq_reads <= 2 if name == "historical" else model_calls == 1)
                   and stage.get("agentName") == agent and stage.get("agentVersion") == pins[version_key]
                   and bool(stage.get("responseId")) and stage["responseId"] in stage.get("responseIds", [])
                   and bool(stage.get("modelCallTrace")) and bool(stage.get("responseIds"))
                   and re.fullmatch(r"[a-f0-9]{64}", stage.get("resultSha256", "")) is not None)
        calls.append({"stage": name, "verifiedInvocation": bool(invoked), "agentCalled": bool(called),
                      **{key: stage.get(key) for key in ("agentName", "agentVersion",
                                                       "assessmentMethod", "status", "error")},
                      "responseId": stage.get("responseId") or (returned[-1] if returned else None),
                      "actualModelCalls": model_calls,
                      "iqReadCount": iq_reads})
    return {"projection": projection, "calls": calls, "sourceHashes": installed,
            **({"diagnostic": diagnostic} if diagnostic is not None else {}),
            "before": before_protected, "after": after_protected,
            "protectedRecordsUnchanged": True, "caseAndInitialRecordsUnchanged": True,
            "allContinuationAgentsInvoked": all(item["verifiedInvocation"] for item in calls),
            "allContinuationAgentsCalled": all(item["agentCalled"] for item in calls),
            "humanReviewSubmittedByProbe": False}


def execute(request):
    import os
    import re
    import json
    import target
    from target.evidence import UTILITY
    from target.evidence_api import from_environment
    from target.monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer
    from target.utility_config import configuration_digest

    files = {path.stem: path for path in Path(target.__file__).parent.glob("*.py")}
    if (set(request["sourceHashes"]) != set(files)
            or any(not re.fullmatch(r"[a-z_][a-z0-9_]*", name) for name in request["sourceHashes"])):
        raise RuntimeError("The complete installed production Python source set must match the tested source")
    installed = {name: hashlib.sha256(files[name].read_text().encode()).hexdigest() for name in files}
    if installed != request["sourceHashes"]:
        raise RuntimeError("Installed production modules differ from the tested source")
    app = from_environment()
    runtime = app.config["MONITORING_RUNTIME"]
    impact = app.config["CYBER_IMPACT_RUNTIME"]
    if request["operation"] != "inspect" and (
            runtime.enabled or runtime.thread is not None or impact.enabled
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
    store = CosmosWorkflowStore(PrivateWorkflowContainer(
        os.environ["EVIDENCE_IQ_COSMOS_ENDPOINT"], reader.evidence.credential), [UTILITY])
    if request["operation"].startswith("followup-"):
        return execute_existing_followup(app, store, request, installed)
    workflow = store.read_existing(UTILITY)
    readiness = {
            "configurationVersion": selected, "policy": binding["configuration"]["configuration"],
            "configurationSha256": binding["configuration"]["contentSha256"],
            "approvedContext": True, **assessor_binding(runtime.assessor),
            "sourceHashes": installed,
            "workflowReadiness": {
                "sha256": configuration_digest(workflow), "revision": workflow["revision"],
                "senderConfigured": runtime.sender is not None,
                "scheduler": workflow["scheduler"],
                "tasks": [{"id": task["id"], "status": task["status"]} for task in workflow["tasks"].values()],
                "cases": len(workflow["cases"]),
                "notifications": [{"messageId": item["messageId"], "status": item["status"],
                                   "attempts": item["attempts"], "serviceStatus": item.get("serviceStatus")}
                                  for item in workflow["notifications"].values()],
            },
    }
    if request["operation"] == "inspect":
        readiness["sentinelMonitoring"] = {
            "readOnly": True, "configuredEnabled": runtime.enabled,
            "scheduledEnabled": runtime.scheduled_enabled,
            "sourceConfigured": runtime.sentinel_source is not None,
            "pollSeconds": runtime.poll_seconds,
            "tasks": [task for task in workflow["tasks"].values() if "sentinelTrigger" in task],
            "assessmentDays": workflow["assessmentDays"],
            "lastEvaluation": workflow["lastEvaluation"], "visibility": workflow["visibility"],
        }
        if "caseId" in request:
            if request["caseId"] != "e9b29284-9750-5e46-8af0-ae1f841fc9d9":
                raise ValueError("Only the original case can be inspected")
            readiness["existingCase"] = workflow["cases"].get(request["caseId"])
            readiness["existingFollowUps"] = workflow["followUps"]
            readiness["existingInitialNotification"] = workflow["notifications"].get(
                (readiness["existingCase"] or {}).get("notificationId"))
            if request.get("includeCanonicalFollowUps") is True:
                readiness["existingFollowUpsCanonical"] = json.dumps(
                    workflow["followUps"], sort_keys=True, separators=(",", ":"), allow_nan=False)
        return readiness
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
    workflow_result = None
    transport_name = ("_invoke_decision" if assessor_binding(runtime.assessor)["assessmentInterface"]
                      == "microsoft-decision-v1" else "_invoke")
    transport = getattr(runtime.assessor, transport_name)
    model_attempts = []
    def recorded_transport(payload):
        model_attempts.append(True)
        return transport(payload)
    setattr(runtime.assessor, transport_name, recorded_transport)
    try:
        if request["scenario"] == "concern":
            workflow_readiness(readiness)
            if gaps:
                raise RuntimeError("Fresh complete plant evidence is required before the case/notification test")
            workflow_result, result, evaluation = execute_workflow(runtime, reader, joined, request, store)
            if result is None:
                raise RuntimeError("Workflow did not complete an actual model assessment; inspect its durable task")
        else:
            result = runtime.assessor.evaluate(joined)
    finally:
        setattr(runtime.assessor, transport_name, transport)
    model_invoked = bool(model_attempts)
    if workflow_result is not None:
        workflow_result["modelInvocationPerformed"] = model_invoked
    if result["gaps"] != gaps:
        raise RuntimeError("Actual result did not preserve the production-derived evidence gaps")
    expectation = outcome_expectation(request["scenario"], evaluation, result)
    after = fingerprints()
    protected = [key for key in before if key != "workflow" or workflow_result is None]
    if any(before[key] != after[key] for key in protected):
        raise RuntimeError("Diagnostic assessment unexpectedly changed persisted configuration/workflow state")
    return {
        "runId": request["runId"], "result": result,
        "passed": (False if workflow_result.get("error") or expectation["status"] != "met" else None)
                  if workflow_result else
                  (None if expectation["status"] == "context-dependent" else expectation["status"] == "met"),
        "expectation": expectation,
        "configurationVersion": selected, "configurationSha256": request["configurationSha256"],
        **assessor_binding(runtime.assessor), "sourceHashes": installed,
        "evaluation": evaluation, "iq": package,
        "before": before, "after": after, "workflowRecordsUnchanged": before == after,
        "protectedRecordsUnchanged": True,
        **({"workflow": workflow_result} if workflow_result else {}),
        "assessmentMode": ("Installed MonitoringWorkflow.tick, persisted case/outbox and bounded ACS submission; workers paused"
                           if workflow_result else
                           f"Installed {type(runtime.assessor).__name__}.evaluate; production evidence gate; no model call"
                           if not model_invoked else
                           f"Installed {type(runtime.assessor).__name__}.evaluate with existing IQ history; scheduler/case workflow not exercised"),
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
        "securityAssessmentPerformed": False, "emailSent": bool(workflow_result and workflow_result["emailSubmitted"]),
    }
