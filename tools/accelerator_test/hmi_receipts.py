"""Read-only projection of explicitly selected synthetic HMI test receipts."""
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import uuid

from .scenarios import STREAM, UTILITY, validate_hmi_plant_records

ROOT = Path(__file__).resolve().parents[2]
OPERATIONS = re.compile(r"[0-9]+-(admit|monitor|initial-notice|coach|historical-ready|historical|advice|final-notice|poll|read|public-readback)\.json")
ROLES = (
    ("monitoring", "Monitoring", "monitoringAssessment"),
    ("coach", "Operator Coach", "operatorCoaching"),
    ("historical", "Historical", None),
    ("responseCoordination", "Coordinator", "responseCoordination"),
    ("exposureAssessment", "Exposure Assessor", "exposureAssessment"),
)


def load(path):
    if path.is_symlink() or path.stat().st_size > 3_000_000:
        raise ValueError("Linked or oversized HMI receipt is not admitted")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError("HMI receipt is incomplete or invalid; no new progress is claimed") from error


class HmiReceipts:
    def __init__(self, directories, *, root=ROOT):
        boundary = (root / ".local").resolve()
        self.directories = tuple(Path(path).resolve() for path in directories)
        if not self.directories or any(path.parent != boundary for path in self.directories):
            raise ValueError("Select named HMI receipt directories directly inside this worktree's .local")

    def read(self):
        candidates = []
        for directory in self.directories:
            path = directory / "seed-submitted.json"
            if path.exists():
                submitted = load(path)
                candidates.append((datetime.fromisoformat(submitted["submittedAt"]), directory, submitted))
        if not candidates:
            return None
        _, directory, submitted = max(candidates, key=lambda item: item[0])
        request = load(directory / "request.json")
        seed = load(directory / "seed-intent.json")
        run_id = request["runId"]
        if (str(uuid.UUID(run_id)) != run_id or submitted["runId"] != run_id or seed["runId"] != run_id
                or request.get("syntheticData") is not True
                or request.get("actualHmiRequestsAuthorized") is not False):
            raise ValueError("Only the explicitly synthetic five-record HMI run is admitted")
        plant_context = None
        if "plantContext" in seed:
            plant_context = validate_hmi_plant_records(seed["records"], run_id)
            if plant_context != seed["plantContext"]:
                raise ValueError("Synthetic plant-context manifest differs from its source records")
        elif (len(seed["records"]) != 5
              or any(row["Simulation"] is not True or row["Source"] != "hmi"
                     or row["Kind"] != "hmi-audit" for row in seed["records"])):
            raise ValueError("Only five synthetic HMI failures or their complete plant-context fixture is admitted")
        ids = {row["EventId"] for row in seed["records"]}
        expected = 67 if plant_context else 5
        if len(ids) != expected:
            raise ValueError("Distinct generated HMI/plant evidence IDs are required")
        verified_path = directory / "seed-verified.json"
        verified = load(verified_path) if verified_path.exists() else None
        if verified and (set(verified["eventIds"]) != ids or verified["runId"] != run_id
                         or verified["recordsQueryable"] != expected or verified["actualHmiRequests"] != 0):
            raise ValueError("Synthetic ingestion receipt does not match the submitted batch")
        latest, calls, wire, events, proofs, historical = {}, {}, {}, [], [], None
        for path in sorted(directory.iterdir()):
            if not OPERATIONS.fullmatch(path.name):
                continue
            receipt = load(path)
            proofs.append({"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
            if receipt.get("ok") is not True:
                continue
            value = receipt["value"]
            if not (value.get("unrelatedRecordsUnchanged") is True or value.get("recordsUnchanged") is True):
                raise ValueError("HMI progress requires its actual unchanged-record verification")
            case = value.get("case")
            if case and case["id"] != request.get("caseId"):
                raise ValueError("HMI receipt belongs to a different case")
            if case:
                latest = value
            if "historicalReadiness" in value:
                historical = value["historicalReadiness"]
            events.append({"stage": value["operation"], "at": value["observedAt"]})
            for call in value.get("calls", []):
                role = call["role"]
                if role in calls and calls[role]["inputSha256"] != call["inputSha256"]:
                    raise ValueError("Multiple model attempts cannot be presented as one HMI run")
                calls[role] = {key: call.get(key) for key in (
                    "role", "agentName", "agentVersion", "inputSha256", "submittedAt", "finishedAt",
                    "responseId", "responseStatus")}
            for item in value.get("syntheticEmailTransports", []):
                if (not item["subject"].startswith("[SYNTHETIC TEST] ")
                        or not re.fullmatch(r"[a-f0-9]{64}", item["wireSha256"])):
                    raise ValueError("Actual HMI email transport lacks its synthetic-test label")
                wire[item["operationId"]] = item
        case, task = latest.get("case") or {}, latest.get("task") or {}
        steps = [
            {"id": "generation", "name": "Generate test data", "status": "completed",
             "summary": ("Five failed-login audit rows, 31 plant snapshots and 31 health records across 15 minutes; "
                         "zero actual login requests or equipment actions." if plant_context else
                         "Five synthetic HMI audit rows; zero actual login requests or equipment actions.")},
            {"id": "ingestion", "name": "Verify Azure ingestion", "status": "completed" if verified else "pending",
             "summary": f"{expected} exact event IDs independently queryable." if verified else "Upload submitted; verification pending."},
        ]
        for role, name, key in ROLES:
            state = case.get(key, {}) if role == "monitoring" else task if key is None else task.get(key, {})
            call = calls.get(role, {})
            result = state.get("result") or {}
            complete = (state.get("status") == "completed" and call.get("responseStatus") == "completed"
                        and isinstance(result.get("outcome"), str) and bool(result["outcome"])
                        and bool(re.fullmatch(r"resp_[a-f0-9]+", call.get("responseId") or "")))
            coverage_verified = True
            if role == "historical" and plant_context:
                coverage = {item["family"]: item for item in (historical or {}).get("coverage", [])}
                coverage_verified = bool(
                    historical and not historical["gaps"]
                    and all(coverage.get(family, {}).get("count") == count
                            and coverage[family].get("truncated") is False
                            for family, count in (("process", 31), ("health", 31), ("audit", 5))))
                complete = complete and coverage_verified
            held = state.get("status") in (
                "unknown", "failed", "stale", "held", "blocked", "unavailable", "context-unavailable", "capacity-held",
                "daily-assessment-cap-reached", "daily-limit-reached") or (
                    state.get("status") == "completed" and not coverage_verified)
            steps.append({"id": role, "name": name,
                          "status": "completed" if complete else "held" if held else "pending",
                          "outcome": result.get("outcome") if complete else None,
                          "summary": result.get("summary") or "Validated native result persisted."
                                     if complete else state.get("error") or state.get("status") or "Not completed",
                          "agentVersion": call.get("agentVersion"), "responseId": call.get("responseId")})
            if role == "historical" and plant_context:
                if complete:
                    steps[-1]["summary"] = (
                        "Historical verified 31 plant snapshots, 31 health records and five audit records "
                        "across the full 15-minute window. " + steps[-1]["summary"])
                elif held and not coverage_verified:
                    steps[-1]["summary"] = "Complete before/during/after plant-context coverage was not verified."
            activity_end = (case.get("sourceFinding") or {}).get("activityEnd")
            if role == "historical" and steps[-1]["status"] == "pending" and activity_end:
                ready_at = (datetime.fromisoformat(activity_end) + timedelta(minutes=5)).isoformat()
                steps[-1]["summary"] = (
                    f"Not completed. Actual five-minute after-window ends {ready_at}; "
                    "this observer does not submit the assessment.")
        # A rejected HTTP request is not a completed model invocation.
        if next(step for step in steps if step["id"] == "historical")["status"] == "held":
            for path in directory.glob("*-historical-console.txt"):
                if path.stat().st_size > 3_000_000 or path.is_symlink():
                    raise ValueError("Invalid Historical diagnostic receipt")
                match = re.search(r"Foundry assessment failed: HTTP ([0-9]{3}); code=([a-zA-Z0-9_-]+); requestId=([a-zA-Z0-9_-]+)",
                                  path.read_text(encoding="utf-8"))
                if match:
                    step = next(step for step in steps if step["id"] == "historical")
                    step["summary"] = f"HTTP {match[1]} / {match[2]}; request {match[3]}. Attempt held; no replay."
        notices = []
        for kind, name in (("cybersecurity-initial", "Initial test email"), ("utility-impact-final", "Final test email")):
            entry = next((item for item in latest.get("notifications", []) if item["kind"] == kind), {})
            labelled = entry.get("operationId") in wire
            complete = labelled and entry.get("attempts") == 1 and entry.get("serviceStatus") == "Succeeded"
            held = entry.get("status") in ("unknown", "failed", "held", "not-configured") or entry.get(
                "serviceStatus") in ("Failed", "Canceled")
            notices.append({**{key: entry.get(key) for key in (
                "kind", "status", "operationId", "attempts", "serviceStatus")},
                "syntheticLabelVerified": labelled})
            submitted_once = entry.get("status") == "submitted" and entry.get("attempts") == 1
            steps.append({"id": kind, "name": name,
                          "status": "completed" if complete else "held" if held else "submitted" if submitted_once else "pending",
                          "summary": "ACS processed the labelled test email; inbox receipt is unverified." if complete
                          else f"Native send held: {entry.get('serviceStatus') or entry.get('status')}; no resend." if held
                          else f"Submitted once; ACS status {entry.get('serviceStatus')}; no resend or inbox claim."
                          if submitted_once else
                          "Not processed; no resend or recipient acknowledgement is triggered by this view."})
        passed = all(step["status"] == "completed" for step in steps)
        order = ["generation", "ingestion", "monitoring", "cybersecurity-initial", "coach",
                 "historical", "responseCoordination", "exposureAssessment", "utility-impact-final"]
        steps.sort(key=lambda step: order.index(step["id"]))
        return {"runId": run_id, "scenario": "hmi", "mode": "actual-test", "passed": passed,
                "stage": "completed" if passed else "held" if any(step["status"] == "held" for step in steps) else "running",
                "observedAt": latest.get("observedAt", submitted["submittedAt"]), "caseId": case.get("id"),
                "plan": {"records": seed["records"], "utilityId": UTILITY, "stream": STREAM},
                "plantContext": plant_context, "historicalCoverage": historical,
                "ingestion": {"expected": expected, "queryable": expected if verified else 0,
                              "complete": bool(verified)},
                "steps": steps, "calls": list(calls.values()), "notifications": notices,
                "procedure": latest.get("procedure"),
                "events": events, "receiptFiles": proofs, "readOnly": True,
                "actualHmiRequests": 0, "equipmentActions": 0}
