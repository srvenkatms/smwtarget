"""Read-only, minimized investigation history; processing completion is not resolution."""
from datetime import datetime, timezone

from .case_handoff import canonical_guid
from .evidence import UTILITY, utc
from .utility_config import text

LABELS = {
    "monitoring": "Monitoring triage", "impact": "Historical plant assessment",
    "coach": "Operator Coach", "coordination": "Response Coordinator advisory",
    "exposure": "Exposure Assessor",
}
ATTENTION = frozenset({
    "unknown", "failed", "stale", "held", "suppressed", "context-unavailable",
    "daily-assessment-cap-reached", "capacity-held", "not-configured", "budget-held", "unavailable",
})


def _stage(key, value):
    value = value or {}
    visible = not value.get("visibility")
    result = value.get("result") if visible else None
    status = value.get("status", "not-started") if visible else "stale"
    text(status, 128)
    summary = result.get("summary", "") if result else ""
    if summary:
        text(summary, 2000)
    outcome = result.get("outcome") if result else None
    if outcome is not None:
        text(outcome, 128)
    return {"key": key, "label": LABELS[key], "status": status, "summary": summary,
            "outcome": outcome,
            "startedAt": value.get("startedAt"), "dispatchedAt": value.get("dispatchedAt"),
            "completedAt": value.get("finishedAt", value.get("completedAt")),
            "configured": bool(value)}


def _summary(case, *, native=False, tasks=None, notifications=None):
    canonical_guid(case["id"])
    if case["utilityId"] != UTILITY:
        raise ValueError("Investigation outside the owned utility")
    timeline = []

    def event(at, label, detail):
        if at is not None:
            at = utc(at).isoformat()
        if detail:
            text(detail, 2000)
        timeline.append({"at": at, "label": label, "detail": detail})

    if native:
        latest = case["versions"][-1]
        packet = latest["packet"]
        review = case["review"]
        asset_ids = packet["assetIds"]
        created = case["versions"][0]["submittedAt"]
        start, end = packet["activityStart"], packet["activityEnd"]
        source = "native-report"
        title = "Imported native security report"
        for imported in case["versions"]:
            event(imported["submittedAt"], "Native report imported",
                  f"Report version {imported['version']}; source provenance remains human-attested.")
        for record in case["audit"]:
            if record["action"] != "submit":
                event(record["at"], "Human report decision",
                      f"{record['action']} by {record['actor']}; not incident resolution.")
        if len(tasks or []) > 1:
            raise ValueError("Multiple assessments for one exact native report version")
        assessment = next(iter(tasks or []), None)
        stages = [_stage("impact", assessment)]
        waiting = ["Authorized report review"] if review is None else []
        rejected = review is not None and review["decision"] == "reject"
        version = latest["version"]
    else:
        packet = case["sourceFinding"]
        asset_ids = case.get("assetIds", ["hmi-01"])
        created = case["admission"]["admittedAt"]
        start, end = packet["activityStart"], packet["activityEnd"]
        source, title = "hmi-failed-signins", "Repeated failed HMI sign-ins"
        review, rejected, version = None, False, None
        assessment = case.get("assessment")
        if not assessment and case.get("assessmentAdmission"):
            assessment = {"status": case["assessmentAdmission"]}
        stages = [_stage(key, value) for key, value in (
            ("monitoring", case.get("monitoringAssessment")),
            ("coach", case.get("operatorCoaching")),
            ("impact", assessment),
            ("coordination", case.get("responseCoordination")),
            ("exposure", case.get("exposureAssessment")))]
        event(created, "Audit-derived case admitted",
              "Failed sign-ins are suspicious access, not established compromise.")
        coaching = case.get("operatorCoaching") or {}
        guidance = coaching.get("result") if not coaching.get("visibility") else None
        progress = coaching.get("progress") or {}
        waiting = []
        if guidance and guidance["outcome"] == "guidance":
            acknowledgement = progress.get("acknowledgement")
            if not acknowledgement:
                waiting.append("Operator acknowledgement of Coach guidance")
            else:
                event(acknowledgement["at"], "Guidance acknowledged",
                      f"Recorded by {acknowledgement['actor']}; not procedure execution.")
            steps = progress.get("steps", {})
            if any(not steps.get(str(step["step"]), {}).get("reviewed")
                   for step in guidance["checklist"]):
                waiting.append("Operator review of complete approved procedures")
            for record in progress.get("audit", []):
                event(record["at"], "Coach review record",
                      f"{record['action']} by {record['actor']}; operator-reported review only.")
    event(start, "Source activity began", "Historical source time, not the current plant state.")
    event(end, "Source activity ended", "End of the admitted source activity window.")
    for stage in stages:
        if stage["configured"]:
            if stage["dispatchedAt"]:
                event(stage["dispatchedAt"], stage["label"] + " queued",
                      "Recorded dispatch time, not evidence that processing began.")
            if stage["startedAt"]:
                event(stage["startedAt"], stage["label"] + " started", "Recorded processing start.")
            event(stage["completedAt"], stage["label"] + ": " + stage["status"],
                  stage["summary"] or (f"Validated outcome: {stage['outcome']}. Open case review for complete guidance."
                                       if stage["outcome"] else "No current validated finding is available."))
    notices = []
    for entry in notifications or case.get("notifications", []):
        status = "stale" if entry.get("visibility") else entry["status"]
        item = {"kind": entry["kind"], "status": status,
                "serviceStatus": entry.get("serviceStatus")}
        notices.append(item)
        event(entry.get("attemptedAt", entry.get("createdAt")), "Notification: " + entry["kind"],
              status + (" / service " + item["serviceStatus"] if item["serviceStatus"] else "")
              + ". Service acceptance is not proof of inbox receipt.")
    attention = any(stage["configured"] and (stage["status"] in ATTENTION
                    or stage["status"].endswith("-unavailable")) for stage in stages)
    attention = attention or any(item["status"] in ATTENTION
                                or item["serviceStatus"] in ("Failed", "Canceled", "unknown")
                                for item in notices)
    running = any(stage["status"] == "running" for stage in stages)
    complete = bool(assessment and assessment["status"] == "completed"
                    and not assessment.get("visibility")
                    and all(not stage["configured"] or stage["status"] == "completed" for stage in stages)
                    and all(item["status"] == "delivered" or
                            item["status"] == "submitted" and item["serviceStatus"] == "Succeeded"
                            for item in notices))
    state = ("needs-attention" if attention else "awaiting-human" if waiting else
             "processing" if running else "report-rejected" if rejected else
             "analysis-completed" if complete else "waiting")
    result = (assessment or {}).get("result") if not (assessment or {}).get("visibility") else None
    signal = case.get("monitoringAssessment") or {}
    signal_result = signal.get("result") if not signal.get("visibility") else None
    severity = (signal_result or result or {}).get("severity")
    if severity not in ("none", "low", "medium", "high", "critical"):
        severity = "not-assessed"
    for asset in asset_ids:
        text(asset, 64)
    timeline.sort(key=lambda item: (item["at"] is None, utc(item["at"]) if item["at"] else
                                  datetime.max.replace(tzinfo=timezone.utc)))
    dated = [item["at"] for item in timeline if item["at"]]
    return {"id": case["id"], "utilityId": UTILITY, "sourceKind": source,
            "title": title, "assetIds": asset_ids, "severity": severity, "state": state,
            "active": state not in ("analysis-completed", "report-rejected"),
            "createdAt": utc(created).isoformat(), "updatedAt": max(dated, key=utc),
            "activityStart": utc(start).isoformat(), "activityEnd": utc(end).isoformat(),
            "reportVersion": version, "stages": stages, "waitingOn": waiting,
            "notifications": notices, "timeline": timeline,
            "incidentResolution": "not-established"}


def snapshot(workflow, impact=None):
    cases = []
    audit = None
    if impact is not None and impact.failed_signins is not None:
        audit = impact.failed_signins.status()
        cases.extend(_summary(case) for case in audit["cases"])
    for case in workflow.store.read_existing(UTILITY)["cases"].values():
        latest = case["versions"][-1]
        status = impact.status(case["id"], latest["version"]) if impact is not None else {}
        cases.append(_summary(case, native=True, tasks=status.get("tasks"),
                              notifications=status.get("notifications")))
    if len(cases) > 256 or len({(case["sourceKind"], case["id"]) for case in cases}) != len(cases):
        raise ValueError("Investigation history exceeds its bounded source scope")
    cases.sort(key=lambda case: (utc(case["updatedAt"]), case["id"]), reverse=True)
    return {"schemaVersion": "1", "utilityId": UTILITY,
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "runtime": {"enabled": bool(impact and impact.enabled),
                        "notificationsEnabled": bool(impact and impact.notifications_enabled),
                        "visibility": (audit or {}).get("visibility")},
            "cases": cases,
            "limitations": [
                "History contains admitted Target cases only; it is not a live incident inventory.",
                "Analysis completion or report rejection does not resolve a source incident or establish plant safety.",
                "Reading this view never invokes agents, sends notifications or activates workers.",
                "Service acceptance is not proof of inbox receipt. Undated events have no recorded timestamp.",
            ]}
