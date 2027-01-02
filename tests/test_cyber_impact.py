"""Fixture-only UC01 workflow tests. These are not live operational proof."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
import json
from types import SimpleNamespace
import uuid

import pytest

from target.cyber_impact import CyberImpact
from target.cyber_impact_contract import historical_packet, validate_result
from target.cyber_impact_foundry import CyberImpactAssessor
from target.cyber_review import CyberReviewConflict, CyberReviewDenied
from target.cyber_review_api import create_cyber_review_app
from target.evidence import UTILITY, normalize, utc
from target.evidence_query import MonitorEvidence, SourceUnavailable
from target.monitoring_foundry import AssessmentUnavailable
from target.monitoring_state import CosmosWorkflowStore, WorkflowCapacity
from target.monitoring_workflow import MonitoringWorkflow, WorkflowConflict
from target import security_evidence as security
from test_cyber_review import INCIDENT, approve, setup_review
from test_evidence import process_row, settings
from test_monitoring_context import NOW, WORKSPACE
from test_monitoring_workflow import MemoryContainer
from test_security_evidence import host_row, network_row
from test_utility_configuration import ACTOR, APPROVER


class HistoricalEvidence:
    def __init__(self):
        self.calls, self.damage = [], None
        self.records = {family: [] for family in (
            "process", "audit", "health", "windows", "linux", "firewall", "vpn")}
        for minute in range(15, -1, -1):
            at = NOW - timedelta(minutes=minute)
            self.records["process"].append(normalize(process_row(at, NOW), WORKSPACE, NOW))
            payload = {"auditCursor": 100 if minute > 7 else 101}
            self.records["health"].append(self.record("hmi-health", "hmi", at, payload))
        audit = {"actor": "fixture-user", "session": "fixture-session", "path": "/pump",
                 "method": "POST", "result": "intent", "source": "fixture",
                 "requestId": str(uuid.uuid4()), "action": {"pump": 1}}
        self.records["audit"].append(self.record("hmi-audit", "hmi", NOW - timedelta(minutes=7), audit))

    @staticmethod
    def record(kind, source, at, payload):
        return normalize([str(uuid.uuid4()), at.isoformat(), NOW.isoformat(), source,
                          kind, json.dumps(payload), ""], WORKSPACE, NOW)

    def historical_window(self, utility, family, start, end, retrieved_at):
        self.calls.append((utility, family, start, end, retrieved_at))
        if self.damage == "outage":
            raise SourceUnavailable("Fixture outage")
        records = deepcopy(self.records[family])
        body = {"utilityId": utility, "workspaceId": WORKSPACE, "family": family,
                "windowStart": start, "windowEnd": end, "retrievedAt": retrieved_at,
                "records": records, "truncated": self.damage == "truncated"}
        if self.damage == "foreign":
            body["workspaceId"] = "00000000-0000-4000-8000-000000000001"
        if self.damage == "duplicate" and records:
            records.append(deepcopy(records[0]))
        if self.damage == "corrupt" and records:
            records[0]["payload"] = {}
        return body

    def add_security(self, family, at=None):
        row = host_row(family) if family in ("windows", "linux") else network_row(
            "firewall" if family == "firewall" else "vpn-site")
        row[0] = uuid.uuid4().hex * 2
        row[1], row[2] = (at or NOW - timedelta(minutes=7)).isoformat(), NOW.isoformat()
        record = security.normalize(row, WORKSPACE, NOW, family)
        self.records[family].append(record)
        return record


class Assessor:
    def __init__(self):
        self.calls, self.callback, self.failure = [], None, False
        self.outcome = "no-impact-observed-in-available-evidence"

    def evaluate(self, request):
        self.calls.append(deepcopy(request))
        if self.callback:
            self.callback()
        if self.failure:
            raise AssessmentUnavailable("Fixture unknown paid response")
        ids = list(dict.fromkeys(item["eventId"] for item in request["observations"] + request["audit"]))
        ids += [item["eventId"] for item in request.get("security", [])[:1]]
        return {"outcome": self.outcome, "severity": "low",
                "summary": "<script>fixture literal summary, not live proof</script>", "evidenceIds": ids}


def setup_impact(*, enabled=True, notifications=True):
    review, packet, _, context, control = setup_review()
    approved = approve(review, review.submit(ACTOR, 0, packet))
    clock = {"now": NOW}
    evidence, assessor = HistoricalEvidence(), Assessor()
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY], document_id="cyber-impact")
    impact = CyberImpact(store, review, evidence, assessor, enabled=enabled,
                         notifications_enabled=notifications, clock=lambda: clock["now"])
    return impact, review, approved, evidence, assessor, clock, control


def dispatch(impact, approved):
    selected = approved["versions"][-1]
    return impact.dispatch(INCIDENT, APPROVER, approved["revision"], selected["version"], selected["packetSha256"])


def short_activity_impact():
    review, packet, _, _, _ = setup_review()
    center = NOW - timedelta(minutes=7)
    packet.update(activityStart=(center - timedelta(seconds=5)).isoformat(),
                  activityEnd=(center + timedelta(seconds=5)).isoformat())
    approved = approve(review, review.submit(ACTOR, 0, packet))
    source, assessor = HistoricalEvidence(), Assessor()
    audit = source.records["audit"][0]
    audit["observedAt"] = (center + timedelta(seconds=1)).isoformat()
    source.records["process"] = [
        normalize(process_row(center + timedelta(seconds=offset), NOW), WORKSPACE, NOW)
        for offset in range(-300, 301, 10)]
    source.records["health"] = [
        source.record("hmi-health", "hmi", center + timedelta(seconds=offset),
                      {"auditCursor": 100 if offset < 0 else 101})
        for offset in range(-290, 291, 20)]
    store = CosmosWorkflowStore(MemoryContainer(), [UTILITY], document_id="cyber-impact")
    impact = CyberImpact(store, review, source, assessor, enabled=True, clock=lambda: NOW)
    return impact, review, approved, source, assessor, center


@pytest.mark.parametrize("outcome", [
    "no-impact-observed-in-available-evidence", "observed-operational-anomaly"])
def test_short_activity_uses_real_process_sample_and_bounded_health_brackets_without_interpolation(outcome):
    impact, _, approved, source, assessor, center = short_activity_impact()
    assessor.outcome = outcome
    if outcome == "observed-operational-anomaly":
        next(item for item in source.records["process"]
             if item["observedAt"] == center.isoformat())["payload"]["TankLevelPct"] = 99
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    assert len(assessor.calls) == 1
    request = assessor.calls[0]
    assert not request["gaps"]
    first, last = request["activityStart"], request["activityEnd"]
    during_process = [item for item in request["observations"] if first <= item["observedAt"] <= last]
    assert len(during_process) == 1 and during_process[0]["observedAt"] == center.isoformat()
    assert not any(first <= item["observedAt"] <= last for item in request["health"])
    coverage = {item["family"]: item for item in request["coverage"]}
    assert coverage["process"]["during"]["inPhaseSampleCount"] == 1
    assert coverage["health"]["during"]["inPhaseSampleCount"] == 0
    assert coverage["health"]["during"]["complete"] is True
    assert coverage["health"]["during"]["interpolated"] is False
    assert coverage["health"]["during"]["nominalCadenceSeconds"] == 10
    assert coverage["health"]["during"]["maximumGapSeconds"] == 30
    real_health_ids = {item["eventId"] for item in source.records["health"]}
    assert set(coverage["health"]["during"]["bracketingEventIds"]) <= real_health_ids
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert result["outcome"] == outcome
    assert len(result["evidence"]["observations"]) == len(source.records["process"])
    assert len(result["evidence"]["health"]) == len(source.records["health"])
    assert during_process[0]["eventId"] in result["evidenceIds"]
    # Health bracketing never substitutes for an actual during-window process citation.
    candidate = {key: deepcopy(result[key]) for key in ("outcome", "severity", "summary", "evidenceIds")}
    candidate["evidenceIds"].remove(during_process[0]["eventId"])
    with pytest.raises(ValueError, match="before/during/after"):
        validate_result(candidate, request)


@pytest.mark.parametrize("damage", [
    "no-during-process", "health-long-gap", "process-long-gap", "one-sided-health",
    "cursor-reset", "missing-audit", "conflicting-health", "sparse-before", "sparse-after"])
def test_short_activity_missing_real_process_or_bounded_continuity_never_calls_assessor(damage):
    impact, _, approved, source, assessor, center = short_activity_impact()
    if damage == "no-during-process":
        for family in ("windows", "linux", "firewall", "vpn"):
            source.add_security(family, center)
        source.records["process"] = [item for item in source.records["process"]
                                     if item["observedAt"] != center.isoformat()]
    elif damage in ("health-long-gap", "process-long-gap"):
        family = "health" if damage == "health-long-gap" else "process"
        source.records[family] = [
            item for item in source.records[family]
            if abs((utc(item["observedAt"]) - center).total_seconds()) >= 40
            or family == "process" and item["observedAt"] == center.isoformat()]
    elif damage == "one-sided-health":
        source.records["health"] = [item for item in source.records["health"]
                                    if item["observedAt"] < center.isoformat()]
    elif damage == "cursor-reset":
        source.records["health"][-1]["payload"]["auditCursor"] = 0
    elif damage == "missing-audit":
        source.records["audit"] = []
    elif damage == "conflicting-health":
        conflicting = deepcopy(source.records["health"][0])
        conflicting["eventId"] = str(uuid.uuid4())
        conflicting["provenance"]["recordId"] = conflicting["eventId"]
        conflicting["payload"]["auditCursor"] = 99
        source.records["health"].append(conflicting)
    elif damage == "sparse-before":
        source.records["health"] = [
            item for item in source.records["health"]
            if item["observedAt"] >= (center - timedelta(seconds=10)).isoformat()]
    else:
        source.records["health"] = [
            item for item in source.records["health"]
            if item["observedAt"] <= (center + timedelta(seconds=10)).isoformat()]
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert result["outcome"] == "insufficient-evidence" and result["gaps"]
    if damage == "no-during-process":
        assert "process-during-no-actual-observation" in result["gaps"]
        assert len(result["evidence"]["security"]) == 4
    assert not assessor.calls and not impact.store.read(UTILITY)["assessmentDays"]


@pytest.mark.parametrize("after_seconds,accepted", [(15, True), (16, False)])
def test_short_health_bracketing_accepts_thirty_second_gap_but_not_thirty_one(after_seconds, accepted):
    impact, _, approved, source, assessor, center = short_activity_impact()
    for item in source.records["health"]:
        offset = (utc(item["observedAt"]) - center).total_seconds()
        if offset == -10:
            item["observedAt"] = (center - timedelta(seconds=15)).isoformat()
        elif offset == 10:
            item["observedAt"] = (center + timedelta(seconds=after_seconds)).isoformat()
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert (result["outcome"] == "no-impact-observed-in-available-evidence") is accepted
    assert len(assessor.calls) == (1 if accepted else 0)
    if not accepted:
        assert "health-during-unbounded-source-cadence" in result["gaps"]


def test_explicit_dispatch_deduplicates_and_commits_historical_result_and_final_outbox_atomically():
    impact, review, approved, source, assessor, _, control = setup_impact()
    control["fail"] = True  # Current-time process source is irrelevant to historical binding reads.
    assert impact.status(INCIDENT, 1)["tasks"] == []
    assert not source.calls and not assessor.calls
    admitted = dispatch(impact, approved)
    assert len(admitted["tasks"]) == 1 and admitted["tasks"][0]["status"] == "pending"
    assert dispatch(impact, approved) == admitted
    assert not source.calls and not assessor.calls
    assert impact.tick()["status"] == "completed"
    result = impact.status(INCIDENT, 1)
    task = result["tasks"][0]
    assert task["result"]["outcome"] == "no-impact-observed-in-available-evidence"
    assert len(assessor.calls) == 1 and len(source.calls) == 7
    assert [call[1] for call in source.calls] == [
        "process", "audit", "health", "windows", "linux", "firewall", "vpn"]
    assert all(call[2] == (NOW - timedelta(minutes=15)).isoformat() for call in source.calls)
    assert all(call[3] == NOW.isoformat() for call in source.calls)
    assert len(result["notifications"]) == 1
    entry = result["notifications"][0]
    assert entry["kind"] == "utility-impact-final" and entry["status"] == "pending"
    assert entry["packetSha256"] == approved["versions"][-1]["packetSha256"]
    restored = CyberImpact(impact.store, review, source, assessor, enabled=True, notifications_enabled=True)
    assert restored.status(INCIDENT, 1)["tasks"] == result["tasks"]
    assert impact.tick()["status"] == "idle" and len(assessor.calls) == 1
    assert review.read(INCIDENT) == approved


@pytest.mark.parametrize("damage", ["outage", "truncated", "foreign", "duplicate", "corrupt",
                                   "missing-before", "missing-during", "missing-after",
                                   "no-audit", "cursor-reset", "collection-error", "conflict"])
def test_incomplete_or_untrusted_historical_coverage_is_insufficient_without_paid_call(damage):
    impact, _, approved, source, assessor, _, _ = setup_impact()
    if damage.startswith("missing-"):
        phase = damage.removeprefix("missing-")
        first, last = NOW - timedelta(minutes=10), NOW - timedelta(minutes=5)
        source.records["process"] = [
            item for item in source.records["process"]
            if not (phase == "before" and item["observedAt"] <= first.isoformat()
                    or phase == "during" and first.isoformat() <= item["observedAt"] <= last.isoformat()
                    or phase == "after" and item["observedAt"] >= last.isoformat())]
    elif damage == "no-audit":
        source.records["audit"] = []
    elif damage == "cursor-reset":
        source.records["health"][-1]["payload"]["auditCursor"] = 0
    elif damage == "collection-error":
        source.records["health"].append(source.record("collection-error", "edge", NOW, {"source": "plant"}))
    elif damage == "conflict":
        changed = deepcopy(source.records["process"][1])
        changed["eventId"] = str(uuid.uuid4())
        changed["provenance"]["recordId"] = changed["eventId"]
        changed["payload"]["TankLevelPct"] = 70
        source.records["process"].append(changed)
    else:
        source.damage = damage
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    task = impact.status(INCIDENT, 1)["tasks"][0]
    assert task["result"]["outcome"] == "insufficient-evidence"
    assert task["result"]["gaps"] and not assessor.calls
    assert impact.store.read(UTILITY)["assessmentDays"] == {}


def test_historical_old_age_and_late_ingestion_are_not_current_freshness_or_end_time_clamps():
    impact, review, approved, source, assessor, clock, _ = setup_impact()
    clock["now"] += timedelta(hours=2)
    for family in source.records.values():
        for item in family:
            item["ingestedAt"] = clock["now"].isoformat()
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    assert len(assessor.calls) == 1
    coverage = assessor.calls[0]["coverage"]
    assert all(item["lateIngestedRecords"] > 0 for item in coverage if item["count"])
    assert all(item["status"] == "no-records-in-window" for item in coverage if not item["count"])
    assert impact.status(INCIDENT, 1)["tasks"][0]["result"]["outcome"] != "insufficient-evidence"


def test_unknown_reserved_paid_call_is_held_without_automatic_retry_or_refund():
    impact, _, approved, _, assessor, clock, _ = setup_impact()
    assessor.failure = True
    dispatch(impact, approved)
    assert impact.tick()["status"] == "unknown"
    assert len(assessor.calls) == 1
    assert sum(impact.store.read(UTILITY)["assessmentDays"].values()) == 1
    clock["now"] += timedelta(hours=1)
    assert impact.tick()["status"] == "idle"
    assert not impact.status(INCIDENT, 1)["notifications"]
    assert len(assessor.calls) == 1


def test_crashed_reserved_task_expires_to_unknown_and_unreserved_task_can_recover():
    for reserved in (False, True):
        impact, _, approved, _, assessor, clock, _ = setup_impact()
        task_id = dispatch(impact, approved)["tasks"][0]["id"]
        def crash(document):
            document["tasks"][task_id].update(
                status="running", lease={"token": "dead-worker", "until": NOW.isoformat()},
                reservation={"token": "dead-worker", "utcDay": NOW.date().isoformat()} if reserved else None)
            if reserved:
                document["assessmentDays"][NOW.date().isoformat()] = 1
        impact.store.mutate(UTILITY, crash)
        impact.tick()
        task = impact.status(INCIDENT, 1)["tasks"][0]
        assert task["status"] == ("unknown" if reserved else "completed")
        assert len(assessor.calls) == (0 if reserved else 1)


@pytest.mark.parametrize("when", ["before-call", "during-call", "before-send"])
def test_report_replacement_suppresses_stale_assessment_and_notifications(when):
    impact, review, approved, source, assessor, _, _ = setup_impact()
    def replace():
        packet = deepcopy(approved["versions"][-1]["packet"])
        for key in ("binding", "reportSha256"):
            packet.pop(key)
        packet["reportMarkdown"] += "\nFixture revised report invalidates old authorization."
        review.submit(ACTOR, approved["revision"], packet)
    dispatch(impact, approved)
    if when == "before-call":
        replace()
    elif when == "during-call":
        assessor.callback = replace
    assert impact.tick()["status"] == ("completed" if when == "before-send" else "stale")
    if when == "before-send":
        replace()
        sends = []
        impact.deliver(SimpleNamespace(send_cyber=lambda entry: sends.append(entry)))
        assert not sends
        assert impact.status(INCIDENT, 1)["notifications"][0]["status"] == "suppressed"
    state = impact.status(INCIDENT, 1)
    assert state["tasks"][0]["currentApproval"] is False
    assert state["tasks"][0]["result"] is None
    assert not state["notifications"] or when == "before-send"
    assert len(assessor.calls) == (0 if when == "before-call" else 1)


def test_changed_binding_during_call_rejects_commit_and_final_notification():
    impact, review, approved, _, assessor, _, _ = setup_impact()
    original = review.context.read_binding
    def change():
        def mutated(*args):
            result = original(*args)
            result["context"]["reference"]["contentSha256"] = "b" * 64
            return result
        review.context.read_binding = mutated
    assessor.callback = change
    dispatch(impact, approved)
    assert impact.tick()["status"] == "stale"
    state = impact.store.read(UTILITY)
    assert not state["notifications"] and next(iter(state["tasks"].values()))["result"] is None


def test_concurrent_dispatch_and_ticks_only_invoke_one_paid_assessment():
    impact, _, approved, _, assessor, _, _ = setup_impact()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: dispatch(impact, approved), range(2)))
        list(pool.map(lambda _: impact.tick(), range(2)))
    assert len(assessor.calls) == 1 and len(impact.status(INCIDENT, 1)["tasks"]) == 1


def test_daily_cap_and_document_capacity_never_evict_or_invoke():
    impact, _, approved, _, assessor, _, _ = setup_impact()
    dispatch(impact, approved)
    impact.store.mutate(UTILITY, lambda document: document["assessmentDays"].update({NOW.date().isoformat(): 128}))
    assert impact.tick()["status"] == "held" and not assessor.calls
    before = impact.store.read(UTILITY)
    with pytest.raises(WorkflowCapacity):
        impact.store.mutate(UTILITY, lambda document: document["tasks"].update(
            {str(index): {"status": "completed", "fixture": "x" * 7000} for index in range(256)}))
    assert impact.store.read(UTILITY) == before


def test_final_outbox_reuses_delivery_receipts_and_never_resends_unknown():
    impact, _, approved, _, _, _, _ = setup_impact()
    dispatch(impact, approved)
    impact.tick()
    sent = []
    operation = str(uuid.uuid4())
    sender = SimpleNamespace(
        send_cyber=lambda entry: sent.append(entry) or {"status": "submitted", "operationId": operation},
        status=lambda identifier: {"status": "submitted", "operationId": identifier, "serviceStatus": "Succeeded"})
    assert impact.deliver(sender)["status"] == "submitted"
    assert sent[0]["status"] == "sending"
    assert impact.poll(sender)["serviceStatus"] == "Succeeded"
    assert impact.deliver(sender)["status"] == "idle" and len(sent) == 1
    assert impact.status(INCIDENT, 1)["notifications"][0]["status"] == "submitted"


def test_targeted_utility_run_cannot_claim_existing_cyber_notification():
    impact, _, approved, _, _, _, _ = setup_impact()
    dispatch(impact, approved)
    impact.tick()
    before = impact.store.read(UTILITY)["notifications"]
    message_id = next(iter(before))
    sent = []
    sender = SimpleNamespace(send=lambda entry: sent.append(entry))
    with pytest.raises(WorkflowConflict):
        MonitoringWorkflow.deliver(
            impact, sender, message_id=message_id, test_run=str(uuid.uuid4()),
            before_send=lambda entry: None)
    assert not sent
    assert impact.store.read(UTILITY)["notifications"] == before


def test_disabled_and_notification_disabled_gates_do_not_invoke_or_enqueue():
    impact, _, approved, source, assessor, _, _ = setup_impact(enabled=False, notifications=False)
    with pytest.raises(CyberReviewDenied, match="disabled"):
        dispatch(impact, approved)
    assert impact.tick()["status"] == "disabled"
    assert not source.calls and not assessor.calls
    impact, _, approved, _, _, _, _ = setup_impact(notifications=False)
    dispatch(impact, approved)
    impact.tick()
    assert not impact.status(INCIDENT, 1)["notifications"]


def test_api_dispatch_requires_reviewer_current_version_origin_and_explicit_post():
    impact, review, approved, source, assessor, _, _ = setup_impact()
    actor = {"id": ACTOR}
    app = create_cyber_review_app(
        settings(), review, {ACTOR: {UTILITY: ["view", "submit"]}, APPROVER: {UTILITY: ["view", "review"]}},
        reader=SimpleNamespace(identity=lambda *args, **kwargs: actor["id"]), impact=impact)
    client, origin = app.test_client(), settings().origin
    path = f"/api/utilities/{UTILITY}/cases/{INCIDENT}/impact"
    headers = {"Authorization": "Bearer fixture", "Origin": origin}
    body = {"expectedRevision": approved["revision"], "reportVersion": 1,
            "packetSha256": approved["versions"][-1]["packetSha256"]}
    assert client.get(path + "/1", headers=headers, base_url=origin).json["tasks"] == []
    assert not source.calls and not assessor.calls
    assert client.post(path, headers=headers, base_url=origin, json=body).status_code == 403
    actor["id"] = APPROVER
    assert client.post(path, headers={"Authorization": "Bearer fixture"}, base_url=origin, json=body).status_code == 403
    assert client.post(path, headers=headers, base_url=origin, json={**body, "reportVersion": 2}).status_code == 409
    assert client.post(path, headers=headers, base_url=origin, json=body).status_code == 202
    assert len(impact.store.read(UTILITY)["tasks"]) == 1 and not assessor.calls


def test_historical_query_uses_absolute_observation_and_actual_retrieval_cutoff(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    start, end = NOW - timedelta(hours=3), NOW - timedelta(hours=2)
    row = process_row(start, NOW)
    calls = []
    monkeypatch.setattr(provider, "_query", lambda statement, **kwargs: calls.append((statement, kwargs)) or [row])
    source = provider.historical_window(UTILITY, "process", start.isoformat(), end.isoformat(), NOW.isoformat())
    assert len(source["records"]) == 1 and source["records"][0]["ingestedAt"] == NOW.isoformat()
    statement, options = calls[0]
    assert "TimeGenerated > ago(1d)" not in statement
    assert f"IngestedAt <= datetime({NOW.isoformat()})" in statement
    assert f"IngestedAt <= datetime({end.isoformat()})" not in statement
    assert options == {"timespan": "P30D"}
    with pytest.raises(ValueError):
        provider.historical_window(UTILITY, "audit", (NOW - timedelta(days=31)).isoformat(), end.isoformat(), NOW.isoformat())


def test_combined_packet_and_durable_result_preserve_security_sources_without_inventing_asset_links():
    impact, review, approved, source, assessor, _, _ = setup_impact()
    for family, minutes in (("windows", 12), ("linux", 10), ("firewall", 5), ("vpn", 2)):
        source.add_security(family, NOW - timedelta(minutes=minutes))
    source.records["audit"][0]["payload"].update(
        actor="unauthenticated", session=None, path="/login", method="POST", result=401)
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    request = assessor.calls[0]
    assert not request["gaps"] and len(request["security"]) == 4
    assert request["binding"] == approved["versions"][0]["packet"]["binding"]
    assert request["relationships"] == review.context.read_binding(UTILITY, 2)["context"]["relationships"]
    for record in request["security"]:
        assert record["phase"] == {
            "windows": "before", "linux": "during", "firewall": "during", "vpn": "after"}[record["family"]]
        assert {key: value for key, value in record.items() if key != "phase"} == source.records[record["family"]][0]
        assert "assetId" not in record
    assert request["securityAssociation"] == {
        "basis": "owned-utility-resources-and-time-window-only",
        "physicalAssetMapping": "unverified", "causation": "not-established"}
    assert request["audit"][0]["sourceAssetId"] == "hmi-01"
    assert request["audit"][0]["payload"]["path"] == "/login"
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert result["evidence"]["security"] == request["security"]
    assert result["binding"] == request["binding"]
    assert review.read(INCIDENT) == approved
    candidate = assessor.evaluate(request)
    candidate["evidenceIds"] = [identifier for identifier in candidate["evidenceIds"]
                                if identifier not in {row["eventId"] for row in request["security"]}]
    with pytest.raises(ValueError, match="security evidence citation"):
        validate_result(candidate, request)


@pytest.mark.parametrize("damage", [
    "denied", "partial", "workspace", "resource", "outside-window", "future-ingestion",
    "duplicate", "payload", "cutoff", "too-many", "provenance"])
def test_bad_security_family_is_explicit_and_never_uses_other_feeds_as_a_success_fallback(damage):
    impact, _, approved, source, assessor, _, _ = setup_impact()
    for family in ("windows", "linux", "firewall", "vpn"):
        source.add_security(family)
    original = source.historical_window
    def damaged(utility, family, start, end, retrieved_at):
        if family == "firewall" and damage == "denied":
            raise SourceUnavailable("Fixture access denied", status_code=403)
        body = original(utility, family, start, end, retrieved_at)
        if family != "firewall":
            return body
        record = body["records"][0]
        if damage == "partial":
            body["truncated"] = True
        elif damage == "workspace":
            body["workspaceId"] = str(uuid.uuid4())
        elif damage == "resource":
            record["sourceAssetId"] += "-foreign"
        elif damage == "outside-window":
            record["observedAt"] = (utc(start) - timedelta(seconds=1)).isoformat()
        elif damage == "future-ingestion":
            record["ingestedAt"] = (NOW + timedelta(seconds=1)).isoformat()
        elif damage == "duplicate":
            body["records"].append(deepcopy(record))
        elif damage == "payload":
            record["payload"]["category"] = "P2SDiagnosticLog"
        elif damage == "cutoff":
            body["retrievedAt"] = (NOW + timedelta(seconds=1)).isoformat()
        elif damage == "too-many":
            body["records"] *= 251
        elif damage == "provenance":
            record["provenance"]["table"] = "SecurityEvent"
        return body
    source.historical_window = damaged
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert result["outcome"] == "insufficient-evidence" and not assessor.calls
    coverage = {item["family"]: item for item in result["coverage"]}
    assert coverage["firewall"]["status"] == (
        "unauthorized" if damage == "denied" else "partial" if damage == "partial" else "unavailable")
    assert {item["family"] for item in result["evidence"]["security"]} == (
        {"windows", "linux", "firewall", "vpn"} if damage == "partial" else {"windows", "linux", "vpn"})
    assert all(coverage[family]["status"] == "records-returned" for family in ("windows", "linux", "vpn"))
    assert not impact.store.read(UTILITY)["assessmentDays"]


def test_combined_packet_size_limit_is_explicit_and_never_silently_truncates_security():
    impact, _, approved, source, assessor, _, _ = setup_impact()
    for _ in range(50):
        record = source.add_security("firewall")
        record["payload"]["message"] = "x" * 4096
    dispatch(impact, approved)
    assert impact.tick()["status"] == "completed"
    result = impact.status(INCIDENT, 1)["tasks"][0]["result"]
    assert "historical-input-budget-exceeded-no-truncation-fallback" in result["gaps"]
    assert result["outcome"] == "insufficient-evidence" and not assessor.calls
    assert all(not records for records in result["evidence"].values())
    assert all(item["recordsRetained"] is False for item in result["coverage"])
    assert next(item for item in result["coverage"] if item["family"] == "firewall")["count"] == 50


@pytest.mark.parametrize("damage", ["forged-citation", "missing-phase", "no-audit", "false-anomaly", "false-no-impact"])
def test_result_scope_and_ordered_citations_are_server_validated(damage):
    impact, review, approved, source, assessor, _, _ = setup_impact()
    handoff = review.handoff(INCIDENT)
    request = historical_packet(handoff, review.context.read_binding(UTILITY, 2), source, NOW)
    result = assessor.evaluate(request)
    if damage == "forged-citation":
        result["evidenceIds"].append(str(uuid.uuid4()))
    elif damage == "missing-phase":
        result["evidenceIds"] = [item["eventId"] for item in request["observations"]
                                 if item["observedAt"] >= request["activityStart"]]
        result["evidenceIds"] += [item["eventId"] for item in request["audit"]]
    elif damage == "no-audit":
        result["evidenceIds"] = [item["eventId"] for item in request["observations"]]
    elif damage == "false-anomaly":
        result["outcome"] = "observed-operational-anomaly"
    else:
        for observation in request["observations"]:
            observation["value"] = 99
    with pytest.raises(ValueError):
        validate_result(result, request)


def test_binding_only_reads_never_query_current_process_or_knowledge():
    review, _, _, context, control = setup_review()
    control["fail"] = True
    context.evidence.process_window = lambda *args: pytest.fail("No present-time process query")
    context.knowledge = SimpleNamespace(read=lambda *args: pytest.fail("No present-time knowledge query"))
    assert review.configuration(2)["configurationVersion"] == 2


def test_new_foundry_agent_identity_schema_and_no_tools_are_independently_pinned(monkeypatch):
    impact, review, _, source, assessor, _, _ = setup_impact()
    source.add_security("firewall")
    request = historical_packet(review.handoff(INCIDENT), review.context.read_binding(UTILITY, 2), source, NOW)
    instance = CyberImpactAssessor("https://ai-swutgt-fixture.services.ai.azure.com/api/projects/target-monitoring",
                                   None, agent_version="1", workspace=WORKSPACE)
    candidate, calls = assessor.evaluate(request), []
    def invoke(payload):
        calls.append(json.loads(payload))
        return {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(candidate)}]}]}
    monkeypatch.setattr(instance, "_invoke", invoke)
    assert instance.evaluate(request) == candidate
    assert calls[0]["agent_reference"] == {"type": "agent_reference", "name": "target-cyber-impact", "version": "1"}
    assert calls[0]["store"] is False
    assert "reasoning" not in calls[0] and calls[0]["max_output_tokens"] == 8192
    assert json.loads(calls[0]["input"][0]["content"])["security"] == request["security"]
    assert "tools" not in calls[0]
    request["gaps"] = ["fixture-missing-coverage"]
    with pytest.raises(ValueError):
        instance.evaluate(request)
    assert len(calls) == 1
    request["gaps"] = []
    monkeypatch.setattr(instance, "_invoke", lambda payload: {"status": "completed", "output": [
        {"type": "function_call", "name": "untrusted-tool"}]})
    with pytest.raises(AssessmentUnavailable):
        instance.evaluate(request)


def test_disabled_runtime_has_no_agent_sender_or_thread_and_enabled_runtime_is_separate(monkeypatch):
    from target import cyber_impact_runtime as runtime
    _, review, _, _, _, _, _ = setup_impact()
    configured = {"enabled": False, "notificationsEnabled": False, "agentEndpoint": "", "agentVersion": "",
                  "emailEndpoint": "", "senderAddress": "", "recipient": runtime.RECIPIENT}
    monkeypatch.setattr(runtime, "CyberImpactAssessor", lambda *args, **kwargs: pytest.fail("No disabled agent"))
    monkeypatch.setattr(runtime, "AcsEmailSender", lambda *args, **kwargs: pytest.fail("No disabled sender"))
    instance = runtime.CyberImpactRuntime(configured, "https://cosmos-target-abc.documents.azure.com",
                                          None, review, HistoricalEvidence(), clock=lambda: NOW)
    instance.start()
    assert instance.thread is None and instance.sender is None and instance.workflow.assessor is None
    assert instance.workflow.store.document_id == "cyber-impact"
    assert instance.tick_once()["status"] == "disabled"
    for changed in ({**configured, "enabled": "true"}, {**configured, "notificationsEnabled": True},
                    {**configured, "extra": True}, {**configured, "recipient": "outside@example.test"}):
        with pytest.raises(ValueError):
            runtime.CyberImpactRuntime(changed, "https://cosmos-target-abc.documents.azure.com",
                                       None, review, HistoricalEvidence())


def test_enabled_runtime_ticks_explicit_admission_and_uses_cyber_sender_without_live_calls(monkeypatch):
    from target import cyber_impact_runtime as runtime
    _, review, approved, source, assessor, _, _ = setup_impact()
    container, sent = MemoryContainer(), []
    container.document_id = "cyber-impact"
    monkeypatch.setattr(runtime, "PrivateWorkflowContainer", lambda *args, **kwargs: container)
    monkeypatch.setattr(runtime, "CyberImpactAssessor", lambda *args, **kwargs: assessor)
    sender = SimpleNamespace(send_cyber=lambda entry: sent.append(entry) or {"status": "unknown"},
                             status=lambda operation: pytest.fail("Unknown operations cannot be polled"))
    monkeypatch.setattr(runtime, "AcsEmailSender", lambda *args, **kwargs: sender)
    configured = {"enabled": True, "notificationsEnabled": True, "agentEndpoint": "fixture",
                  "agentVersion": "1", "emailEndpoint": "fixture", "senderAddress": "fixture",
                  "recipient": runtime.RECIPIENT}
    instance = runtime.CyberImpactRuntime(configured, "fixture", None, review, source, clock=lambda: NOW)
    assert instance.thread is None
    assert instance.workflow.initial_router is not None
    assert instance.tick_once()["status"] == "idle" and not assessor.calls
    dispatch(instance.workflow, approved)
    assert instance.tick_once()["status"] == "completed"
    assert len(assessor.calls) == len(sent) == 1
    assert sent[0]["kind"] == "utility-impact-final" and sent[0]["status"] == "sending"
    instance.stopping.set()
    instance.start()
    instance.thread.join(timeout=1)
    assert not instance.thread.is_alive()
    instance.stop()


def test_initial_route_is_post_only_admission_without_any_report_and_final_admission_preserves_case_fields(monkeypatch):
    from target.cyber_incident import CyberIncidentRouter
    from test_cyber_incident import native, source as incident_source
    impact, review, approved, source, assessor, _, _ = setup_impact()
    calls = []
    raw = native()
    raw["properties"]["createdTimeUtc"] = (NOW - timedelta(minutes=10)).isoformat()
    raw["properties"]["lastModifiedTimeUtc"] = (NOW - timedelta(minutes=5)).isoformat()
    native_reader, _ = incident_source(monkeypatch, raw)
    native_reader.clock = lambda: NOW
    parsed = native_reader.read(INCIDENT)
    native = SimpleNamespace(read=lambda case_id: calls.append(case_id) or parsed)
    impact.initial_router = CyberIncidentRouter(impact.store, native, clock=lambda: NOW)
    actor = {"id": ACTOR}
    app = create_cyber_review_app(
        settings(), review, {ACTOR: {UTILITY: ["view", "submit"]}, APPROVER: {UTILITY: ["view", "review"]}},
        reader=SimpleNamespace(identity=lambda *args, **kwargs: actor["id"]), impact=impact)
    client, origin = app.test_client(), settings().origin
    path = f"/api/utilities/{UTILITY}/cases/{INCIDENT}/security-notification"
    headers = {"Authorization": "Bearer fixture", "Origin": origin}
    with monkeypatch.context() as no_report:
        no_report.setattr(review, "read", lambda *args: pytest.fail("Initial route cannot require a report"))
        no_report.setattr(review, "handoff", lambda *args: pytest.fail("Initial route cannot require an approval"))
        assert client.get(path, headers=headers, base_url=origin).json["notification"] is None
        assert not calls
        response = client.post(path, headers=headers, base_url=origin, json={})
    assert response.status_code == 202
    assert response.json["notification"]["kind"] == "cybersecurity-initial"
    initial_case = deepcopy(impact.store.read(UTILITY)["cases"][INCIDENT])
    dispatch(impact, approved)
    impact.tick()
    assert impact.store.read(UTILITY)["cases"][INCIDENT] == initial_case
    assert len(impact.status(INCIDENT, 1)["notifications"]) == 1
    sent = []
    impact.deliver(SimpleNamespace(send_cyber=lambda entry: sent.append(entry) or {"status": "unknown"}))
    assert sent[0]["kind"] == "cybersecurity-initial"
    assert len(assessor.calls) == 1
    actor["id"] = APPROVER
    assert client.post(path, headers=headers, base_url=origin, json={}).status_code == 403
