"""Minimized retained Monitoring history from one utility's bounded workflow point read."""
from datetime import timedelta

from .case_handoff import canonical_guid
from .evidence import utc
from .monitoring_state import MAX_BYTES, MAX_CASES
from .monitoring_workflow import _identity
from .utility_config import text
from .utility_scope import UTILITY_SYNC, admitted_utility


def snapshot(document, utility, now, *, include_cases=False):
    admitted_utility(utility)
    if (document["utilityId"] != utility or type(document["revision"]) is not int
            or document["revision"] < 0 or not isinstance(document["cases"], dict)
            or len(document["cases"]) > MAX_CASES):
        raise ValueError("Retained Monitoring history differs from the admitted utility/bound")
    now = utc(now.isoformat())
    cases, categories = [], {}
    pending = {"investigation": 0, "humanReview": 0}
    for key, case in document["cases"].items():
        canonical_guid(key)
        if (case["id"] != key or case["utilityId"] != utility
                or case["kind"] != "potential-concern" or case["incidentStatus"] != "not-confirmed"
                or case["severity"] not in ("low", "medium", "high", "critical")):
            raise ValueError("Retained case is outside preliminary Monitoring scope")
        first, last = utc(case["firstObservedAt"]), utc(case["lastObservedAt"])
        if not first <= last <= now + timedelta(minutes=1):
            raise ValueError("Retained case observation times are invalid")
        tag, condition = case.get("tag"), case.get("condition")
        for value in (tag, condition):
            if value is not None:
                text(value, 64)
        category = f"{tag} / {condition}" if tag and condition else "Uncategorized"
        categories[category] = categories.get(category, 0) + 1
        follow_id = _identity("monitoring-follow-up", key)
        follow = document["followUps"].get(follow_id)
        if utility == UTILITY_SYNC and follow is not None:
            from .sync_followup import selected_followup
            follow = selected_followup(document, key)
        if follow is not None and (
                follow.get("concernId") != key or follow.get("utilityId", utility) != utility):
            raise ValueError("Follow-up differs from the original Monitoring case")
        status = follow.get("status", "unknown") if follow else "unknown"
        text(status, 128)
        reviewed = follow is not None and follow.get("review") is not None
        if status == "awaiting-human-review" and not reviewed:
            pending["humanReview"] += 1
        elif status in ("pending-eligibility", "pending-mon07", "running", "recovery-authorized"):
            pending["investigation"] += 1
        cases.append({
            "id": key, "issueType": category, "severity": case["severity"],
            "firstObservedAt": first.isoformat(), "lastObservedAt": last.isoformat(),
            "followupStatus": status, "humanReview": "recorded" if reviewed else "not-recorded",
            "incidentResolution": "not-established",
        })
    cases.sort(key=lambda case: (utc(case["lastObservedAt"]), case["id"]), reverse=True)
    result = {
        "schemaVersion": "1", "utilityId": utility, "generatedAt": now.isoformat(),
        "revision": document["revision"], "caseCount": len(cases),
        "latestCase": cases[0] if cases else None, "pending": pending,
        "resolutionUnknownCount": len(cases),
        "issueTypes": [{"label": label, "count": categories[label]} for label in sorted(categories)],
        "coverage": {
            "source": "retained-monitoring-workflow", "status": "partial",
            "completeForRetainedDocument": True, "truncated": False,
            "caseLimit": MAX_CASES, "documentByteLimit": MAX_BYTES,
            "firstObservedAt": min((case["firstObservedAt"] for case in cases), key=utc) if cases else None,
            "lastObservedAt": cases[0]["lastObservedAt"] if cases else None,
            "limitations": [
                "Retained Monitoring concerns only, not a complete security incident inventory or all-time history.",
                "One utility workflow point read; at most 128 original cases and 1500000 stored bytes. Overflow fails explicitly.",
                "No time-window or synthetic-run filter. Recovery attempts are not additional cases.",
                "Storage does not automatically evict cases; prior external archival/deletion is not known.",
                "Pending counts use recorded follow-up states only. Completed analysis or human review does not establish incident resolution.",
                "Native reports and HMI investigations require their separate source authorization in Cases & Investigations.",
            ],
        },
    }
    if include_cases:
        result["cases"] = cases
    return result
