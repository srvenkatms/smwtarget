from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
import json
from threading import Barrier, Event, Lock
from types import SimpleNamespace
import uuid

import pytest

from target import monitoring_state, monitoring_workflow
from target.monitoring_state import (
    CAS_ATTEMPTS, CosmosWorkflowStore, PrivateWorkflowContainer, WorkflowCapacity,
    WorkflowConflict, WorkflowUnavailable,
)
from target.monitoring_workflow import APPROVED_RECIPIENT, MonitoringWorkflow
from target.utility_config import configuration_digest
from test_monitoring_contract import NOW, WORKSPACE, packet, result
from test_utility_configuration import configuration


class MemoryContainer:
    """Pure point-transport fixture with real conditional write semantics."""

    def __init__(self):
        self.documents, self.operations = {}, []
        self.lock = Lock()
        self.conflicts = 0
        self.create_race = False

    def operation(self, method, utility, body=None, etag=None):
        with self.lock:
            self.operations.append((method, utility, deepcopy(body), etag))
            if method == "GET":
                if utility not in self.documents:
                    raise KeyError(utility)
                return deepcopy(self.documents[utility])
            if method == "POST" and self.create_race:
                self.create_race = False
                self.documents[utility] = {**deepcopy(body), "_etag": '"etag-0"'}
            if method == "POST" and utility in self.documents:
                raise WorkflowConflict("Already exists")
            if method == "PUT":
                if self.conflicts:
                    self.conflicts -= 1
                    raise WorkflowConflict("Competing writer")
                if self.documents[utility]["_etag"] != etag:
                    raise WorkflowConflict("Stale ETag")
            saved = {**deepcopy(body), "_etag": f'"etag-{body["revision"]}"'}
            self.documents[utility] = saved
            return deepcopy(saved)


class Context:
    workspace = WORKSPACE

    def __init__(self, clock, utility="utility-01"):
        self.clock, self.utility = clock, utility
        self.policy = configuration(utility)
        self.policy["monitoring"]["enabled"] = True
        self.calls = []
        self.damage = None
        self.value = 50

    def read(self, utility, version):
        assert utility == self.utility
        self.calls.append((utility, version))
        if self.damage == "outage":
            raise RuntimeError("Read-only source unavailable")
        request = packet(self.policy)
        now = self.clock()
        request.update(configurationVersion=version, evaluatedAt=now.isoformat(),
                       windowStart=(now - timedelta(minutes=15)).isoformat(), windowEnd=now.isoformat())
        reading = request["observations"][0]
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, now.isoformat()))
        reading["id"] = "reading-" + event_id
        reading["provenance"]["recordId"] = event_id
        reading.update(observedAt=(now - timedelta(seconds=10)).isoformat(), ingestedAt=now.isoformat(),
                       value=self.value)
        if self.damage in ("missing", "stale", "unreviewed"):
            request["context"]["status"] = self.damage
            if self.damage == "missing":
                request["context"]["contentSha256"] = None
        elif self.damage == "stale-reading":
            reading["observedAt"] = (now - timedelta(minutes=10)).isoformat()
        elif self.damage == "missing-reading":
            request["observations"] = []
        elif self.damage == "unavailable":
            request.update(evidenceStatus="unavailable", observations=[])
        elif self.damage == "old-evaluation":
            for key in ("evaluatedAt", "windowStart", "windowEnd"):
                request[key] = (monitoring_workflow.utc(request[key]) - timedelta(minutes=20)).isoformat()
            reading.update(observedAt=(now - timedelta(minutes=20, seconds=10)).isoformat(),
                           ingestedAt=(now - timedelta(minutes=20)).isoformat())
        return {
            "utilityId": utility, "status": "ready", "evaluation": request,
            "configuration": {"utilityId": utility, "version": version,
                              "configuration": deepcopy(self.policy),
                              "contentSha256": configuration_digest(self.policy)},
            "context": {"approvalVerified": self.damage not in ("missing", "stale", "unreviewed")},
        }


class Assessor:
    def __init__(self, outcome="potential-concern"):
        self.outcome, self.calls = outcome, []
        self.failure = False
        self.hook = None

    def evaluate(self, joined):
        self.calls.append(deepcopy(joined))
        if self.hook:
            self.hook()
        if self.failure:
            raise RuntimeError("Assessment unavailable")
        return result(joined["evaluation"], joined["configuration"]["configuration"], self.outcome)


def fixture(utility="utility-01", container=None):
    time = [NOW]
    clock = lambda: time[0]
    context = Context(clock, utility)
    assessor = Assessor()
    container = container or MemoryContainer()
    store = CosmosWorkflowStore(container, ["utility-01", "utility-02"])
    worker = MonitoringWorkflow(store, context, assessor, utility=utility,
                                configuration_version=1, recipient=APPROVED_RECIPIENT, clock=clock)
    return worker, store, container, context, assessor, time


def test_restart_stable_utc_admission_and_no_telemetry_copy():
    worker, store, container, context, assessor, time = fixture()
    first = worker.tick()
    assert first["status"] == "potential-concern"
    uuid.UUID(first["taskId"])
    state = store.read("utility-01")
    task = state["tasks"][first["taskId"]]
    assert task["slot"] == NOW.isoformat() and task["attempts"] == 1
    assert state["scheduler"]["1"]["lastTaskId"] == task["id"]
    assert assessor.calls[0]["evaluation"]["evaluationId"] == task["id"]
    assert len(state["cases"]) == len(state["notifications"]) == len(state["followUps"]) == 1
    assert "observations" not in json.dumps(state) and '"value"' not in json.dumps(state)
    restarted = MonitoringWorkflow(CosmosWorkflowStore(container, ["utility-01"]), context, assessor,
                                   utility="utility-01", configuration_version=1,
                                   recipient=APPROVED_RECIPIENT, clock=lambda: time[0])
    assert restarted.tick()["status"] == "idle"
    assert len(assessor.calls) == 1 and len(store.read("utility-01")["tasks"]) == 1
    time[0] += timedelta(seconds=60)
    assert restarted.tick()["taskId"] != first["taskId"]
    assert len(store.read("utility-01")["notifications"]) == 1


def frozen_evidence(context):
    original = context.read
    observations = deepcopy(original(context.utility, 1)["evaluation"]["observations"])
    def read(utility, version):
        joined = original(utility, version)
        start = monitoring_workflow.utc(joined["evaluation"]["windowStart"])
        if joined["evaluation"]["evidenceStatus"] != "unavailable":
            joined["evaluation"]["observations"] = [
                deepcopy(item) for item in observations if monitoring_workflow.utc(item["observedAt"]) >= start]
        return joined
    context.read = read
    return observations


def test_overlapping_windows_and_restart_skip_unchanged_evidence_without_model_charge():
    worker, store, container, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    worker.tick()
    time[0] += timedelta(minutes=1)
    restarted = MonitoringWorkflow(CosmosWorkflowStore(container, ["utility-01"]), context, assessor,
                                   utility="utility-01", configuration_version=1,
                                   recipient=APPROVED_RECIPIENT, clock=lambda: time[0])
    response = restarted.tick()
    assert response["status"] == "no-new-evidence"
    state = store.read("utility-01")
    assert len(assessor.calls) == 1
    assert state["assessmentDays"] == {NOW.date().isoformat(): 1}
    assert state["tasks"][response["taskId"]]["evidenceCounts"] == {
        "newObservations": 0, "reusedObservations": 1, "lateObservations": 0}
    assert len(state["notifications"]) == len(state["followUps"]) == 1
    assert state["visibility"]["status"] == "no-new-evidence"
    assert observations[0]["id"] == state["cases"][next(iter(state["cases"]))]["references"][0]["id"]


def test_late_arrival_older_than_previous_cutoff_is_assessed_once_with_full_context():
    worker, store, _, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    worker.tick()
    time[0] += timedelta(minutes=1)
    late = deepcopy(observations[0])
    late.update(id="reading-late", observedAt=(NOW - timedelta(minutes=2)).isoformat(),
                ingestedAt=time[0].isoformat(), value=5)
    late["provenance"]["recordId"] = str(uuid.uuid4())
    observations.append(late)
    response = worker.tick()
    state = store.read("utility-01")
    assert response["status"] == "potential-concern" and len(assessor.calls) == 2
    assert len(assessor.calls[-1]["evaluation"]["observations"]) == 2
    assert state["tasks"][response["taskId"]]["evidenceCounts"] == {
        "newObservations": 1, "reusedObservations": 1, "lateObservations": 1}
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "no-new-evidence"
    assert len(assessor.calls) == 2
    assert len(store.read("utility-01")["notifications"]) == 2


def test_repeat_ingestion_of_same_source_event_does_not_make_new_work():
    worker, store, _, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    worker.tick()
    time[0] += timedelta(minutes=1)
    observations[0]["ingestedAt"] = time[0].isoformat()
    assert worker.tick()["status"] == "no-new-evidence"
    assert len(assessor.calls) == 1
    assert len(store.read("utility-01")["notifications"]) == 1


def test_late_evidence_extends_existing_case_timeline_without_second_notification():
    worker, store, _, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    worker.tick()
    latest = observations[0]["observedAt"]
    late = deepcopy(observations[0])
    late.update(id="reading-late", observedAt=(NOW - timedelta(minutes=2)).isoformat())
    late["provenance"]["recordId"] = str(uuid.uuid4())
    observations.append(late)
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "potential-concern"
    state = store.read("utility-01")
    case = next(iter(state["cases"].values()))
    assert case["firstObservedAt"] == late["observedAt"] and case["lastObservedAt"] == latest
    assert len(state["notifications"]) == len(state["followUps"]) == 1
    assert len(assessor.calls) == 2


def test_stale_reused_evidence_is_insufficient_not_cached_as_healthy():
    worker, store, _, context, assessor, time = fixture()
    frozen_evidence(context)
    assessor.outcome = "no-concern"
    worker.tick()
    time[0] += timedelta(minutes=6)
    assert worker.tick()["status"] == "insufficient-evidence"
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["visibility"]["status"] == "insufficient-evidence"


def test_partial_read_and_failed_assessment_do_not_acknowledge_new_evidence():
    worker, store, _, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    context.damage = "unavailable"
    assert worker.tick()["status"] == "insufficient-evidence"
    assert "evidenceProgress" not in store.read("utility-01")["scheduler"]["1"]
    context.damage = None
    time[0] += timedelta(minutes=1)
    assessor.failure = True
    assert worker.tick()["status"] == "retry-pending"
    assert "evidenceProgress" not in store.read("utility-01")["scheduler"]["1"]
    assessor.failure = False
    assert worker.tick()["status"] == "potential-concern"
    assert len(store.read("utility-01")["scheduler"]["1"]["evidenceProgress"]["processed"]) == len(observations)


def test_changed_processed_measurement_fails_without_acknowledgement_or_model_call():
    worker, store, _, context, assessor, time = fixture()
    observations = frozen_evidence(context)
    worker.tick()
    prior = deepcopy(store.read("utility-01")["scheduler"]["1"]["evidenceProgress"])
    time[0] += timedelta(minutes=1)
    observations[0]["value"] = 5
    assert worker.tick()["status"] == "retry-pending"
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["scheduler"]["1"]["evidenceProgress"] == prior


def test_evidence_progress_commits_atomically_with_case_and_survives_cas_retries():
    worker, store, container, context, assessor, _ = fixture()
    frozen_evidence(context)
    assessor.hook = lambda: setattr(container, "conflicts", 2)
    response = worker.tick()
    state = store.read("utility-01")
    assert state["scheduler"]["1"]["evidenceProgress"]["taskId"] == response["taskId"]
    assert len(state["notifications"]) == len(assessor.calls) == 1


def test_evidence_ledger_capacity_blocks_before_model_and_preserves_checkpoint(monkeypatch):
    worker, store, _, _, assessor, _ = fixture()
    monkeypatch.setattr(monitoring_workflow, "MAX_PROCESSED_OBSERVATIONS", 0)
    with pytest.raises(WorkflowCapacity, match="ledger full"):
        worker.tick()
    assert assessor.calls == []
    assert "evidenceProgress" not in store.read("utility-01")["scheduler"]["1"]


def test_restart_beyond_window_records_persistent_catch_up_gap_and_bounds_ledger():
    worker, store, _, context, assessor, time = fixture()
    worker.tick()
    time[0] += timedelta(minutes=20)
    worker.tick()
    state = store.read("utility-01")
    progress = state["scheduler"]["1"]["evidenceProgress"]
    assert len(progress["processed"]) == 1
    assert progress["coverageGap"] == {
        "windowStart": NOW.isoformat(), "windowEnd": (NOW + timedelta(minutes=5)).isoformat()}
    assert state["visibility"]["status"] == "catch-up-gap"
    worker.tick()
    assert store.read("utility-01")["visibility"]["status"] == "catch-up-gap"
    assert len(assessor.calls) == 2


def test_new_configuration_reassesses_same_evidence_in_its_own_scope():
    worker, store, _, context, assessor, _ = fixture()
    frozen_evidence(context)
    worker.tick()
    worker.configuration_version = 2
    assert worker.tick()["status"] == "potential-concern"
    state = store.read("utility-01")
    assert len(assessor.calls) == 2
    assert set(state["scheduler"]) == {"1", "2"}
    assert all(len(entry["evidenceProgress"]["processed"]) == 1
               for entry in state["scheduler"].values())


def test_reviewed_context_change_reassesses_without_recounting_existing_evidence():
    worker, store, _, context, assessor, time = fixture()
    frozen_evidence(context)
    worker.tick()
    original = context.read
    def revised(utility, version):
        joined = original(utility, version)
        joined["evaluation"]["context"]["contentSha256"] = "b" * 64
        return joined
    context.read = revised
    time[0] += timedelta(minutes=1)
    response = worker.tick()
    assert response["status"] == "potential-concern" and len(assessor.calls) == 2
    assert store.read("utility-01")["tasks"][response["taskId"]]["evidenceCounts"] == {
        "newObservations": 0, "reusedObservations": 1, "lateObservations": 0}


def test_source_and_context_gates_still_run_for_previously_assessed_evidence():
    worker, store, _, context, assessor, time = fixture()
    frozen_evidence(context)
    worker.tick()
    prior = deepcopy(store.read("utility-01")["scheduler"]["1"]["evidenceProgress"])
    context.damage = "unreviewed"
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "insufficient-evidence"
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["scheduler"]["1"]["evidenceProgress"] == prior


def test_reused_snapshot_visibility_becomes_stale_if_worker_stops_polling():
    worker, _, _, context, _, time = fixture()
    frozen_evidence(context)
    worker.tick()
    time[0] += timedelta(minutes=1)
    worker.tick()
    time[0] += timedelta(seconds=181)
    assert worker.signals("utility-01", 15)["visibility"]["status"] == "stale"


def test_create_race_and_conflicting_updates_are_bounded_and_not_silent():
    worker, store, container, *_ = fixture()
    container.create_race = True
    assert store.read("utility-01")["revision"] == 0
    container.conflicts = 2
    assert store.mutate("utility-01", lambda doc: doc.update(
        visibility={"status": "fixture"}))["revision"] == 1
    before = store.read("utility-01")
    container.conflicts = CAS_ATTEMPTS
    with pytest.raises(WorkflowConflict, match="budget exhausted"):
        store.mutate("utility-01", lambda doc: doc.update(visibility=None))
    assert store.read("utility-01") == before


def test_checkpoint_only_advances_with_durable_admission():
    worker, store, container, *_ = fixture()
    store.read("utility-01")
    container.conflicts = CAS_ATTEMPTS
    with pytest.raises(WorkflowConflict):
        worker.tick()
    assert store.read("utility-01")["scheduler"] == {}
    assert store.read("utility-01")["tasks"] == {}
    assert worker.tick()["status"] == "potential-concern"


def test_actual_concurrent_cas_writers_preserve_both_mutations():
    _, store, *_ = fixture()
    store.read("utility-01")
    barrier = Barrier(2)
    def update():
        attempts = 0
        def mutate(document):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                barrier.wait(timeout=10)
            visibility = document["visibility"] or {"count": 0}
            document["visibility"] = {"count": visibility["count"] + 1}
        return store.mutate("utility-01", mutate)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(update) for _ in range(2)]
        for future in futures:
            future.result()
    assert store.read("utility-01")["visibility"]["count"] == 2
    assert store.read("utility-01")["revision"] == 2


def test_backlog_keeps_unadmitted_slots_and_does_not_drop_history():
    worker, store, _, _, _, time = fixture()
    worker.tick()
    time[0] += timedelta(minutes=40)
    worker.tick()
    state = store.read("utility-01")
    assert len(state["tasks"]) == 33
    assert sum(task["status"] in ("pending", "running") for task in state["tasks"].values()) == 31
    assert state["scheduler"]["1"]["lastSlot"] == int((NOW + timedelta(minutes=32)).timestamp())
    assert state["visibility"]["status"] == "backlog-full"
    worker.tick()
    assert store.read("utility-01")["scheduler"]["1"]["lastSlot"] == int((NOW + timedelta(minutes=33)).timestamp())


def test_history_and_outbox_capacity_fail_atomically_without_eviction(monkeypatch):
    worker, store, _, _, _, time = fixture()
    worker.tick()
    before = store.read("utility-01")
    monkeypatch.setattr(monitoring_workflow, "MAX_TASKS", 1)
    time[0] += timedelta(minutes=1)
    with pytest.raises(WorkflowCapacity, match="history"):
        worker.tick()
    assert store.read("utility-01") == before
    monkeypatch.undo()
    other, other_store, *_ = fixture()
    monkeypatch.setattr(monitoring_state, "MAX_OUTBOX", 0)
    with pytest.raises(WorkflowCapacity, match="notifications"):
        other.tick()
    state = other_store.read("utility-01")
    assert state["cases"] == state["notifications"] == state["followUps"] == {}
    assert next(iter(state["tasks"].values()))["status"] == "running"


def test_document_byte_capacity_does_not_change_saved_state(monkeypatch):
    _, store, *_ = fixture()
    before = store.read("utility-01")
    monkeypatch.setattr(monitoring_state, "MAX_BYTES", 1000)
    with pytest.raises(WorkflowCapacity):
        store.mutate("utility-01", lambda doc: doc.update(visibility={"details": "x" * 1001}))
    assert store.read("utility-01") == before


def test_concurrent_ticks_share_utility_lease_and_one_notification():
    worker, store, container, context, assessor, time = fixture()
    entered, release = Event(), Event()
    def pause():
        entered.set()
        assert release.wait(10)
    assessor.hook = pause
    other = MonitoringWorkflow(CosmosWorkflowStore(container, ["utility-01"]), context, assessor,
                               utility="utility-01", configuration_version=1,
                               recipient=APPROVED_RECIPIENT, clock=lambda: time[0])
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(worker.tick)
        assert entered.wait(10)
        try:
            assert other.tick()["status"] == "idle"
        finally:
            release.set()
        assert running.result()["status"] == "potential-concern"
    state = store.read("utility-01")
    assert len(assessor.calls) == 1
    assert len(state["cases"]) == len(state["notifications"]) == 1
    assert next(iter(state["notifications"].values()))["status"] == "not-configured"


def test_cas_retries_during_concern_completion_do_not_duplicate_outboxes():
    worker, store, container, _, assessor, _ = fixture()
    assessor.hook = lambda: setattr(container, "conflicts", 2)
    worker.tick()
    state = store.read("utility-01")
    assert len(assessor.calls) == 1
    assert len(state["cases"]) == len(state["notifications"]) == len(state["followUps"]) == 1


def test_expired_lease_is_reclaimed_and_old_worker_cannot_commit():
    worker, store, container, context, assessor, time = fixture()
    second_assessor = Assessor()
    second = MonitoringWorkflow(store, context, second_assessor, utility="utility-01",
                                configuration_version=1, recipient=APPROVED_RECIPIENT,
                                clock=lambda: time[0])
    def take_over():
        time[0] += timedelta(seconds=121)
        assert second.tick()["status"] == "potential-concern"
    assessor.hook = take_over
    response = worker.tick()
    assert response["status"] == "lease-lost"
    state = store.read("utility-01")
    task = state["tasks"][response["taskId"]]
    assert task["attempts"] == 2 and task["status"] == "completed"
    assert len(state["notifications"]) == 1
    # The first result cannot overwrite the second lease owner's durable summary.
    assert state["cases"][next(iter(state["cases"]))]["evaluationId"] == response["taskId"]
    assert state["scheduler"]["1"]["evidenceProgress"]["windowEnd"] == time[0].isoformat()


def test_poison_task_attempts_stop_at_three_and_expiration_is_visible():
    worker, store, _, _, assessor, _ = fixture()
    assessor.failure = True
    assert worker.tick()["status"] == "retry-pending"
    assert worker.tick()["status"] == "retry-pending"
    assert worker.tick()["status"] == "failed"
    assert worker.tick()["status"] == "idle"
    state = store.read("utility-01")
    task = next(iter(state["tasks"].values()))
    assert task["status"] == "expired" and task["attempts"] == 3
    assert state["visibility"]["status"] == "assessment-expired"
    assert state["cases"] == {}
    assert state["assessmentDays"] == {NOW.date().isoformat(): 3}


def test_daily_cap_reserves_all_128_calls_and_blocks_further_calls_visibly():
    worker, store, _, _, assessor, time = fixture()
    assessor.outcome = "insufficient-evidence"
    for _ in range(128):
        assert worker.tick()["status"] == "insufficient-evidence"
        time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "daily-assessment-cap-reached"
    assert worker.tick()["status"] == "daily-assessment-cap-reached"
    state = store.read("utility-01")
    assert len(assessor.calls) == 128
    assert state["assessmentDays"] == {NOW.date().isoformat(): 128}
    pending = [task for task in state["tasks"].values() if task["status"] == "pending"]
    assert len(pending) == 1 and pending[0]["attempts"] == 0
    response = worker.signals("utility-01", 15)
    assert response["signals"] == []
    assert response["visibility"]["status"] == "daily-assessment-cap-reached"
    assert response["visibility"]["details"] == [{
        "utcDay": NOW.date().isoformat(), "attempts": 128, "limit": 128,
    }]


def test_assessment_budget_is_durable_before_call_and_unknown_outcomes_are_not_refunded():
    worker, store, _, _, assessor, _ = fixture()
    reserved = []
    def observe_reservation():
        reserved.append(store.read("utility-01")["assessmentDays"][NOW.date().isoformat()])
        raise TimeoutError("Assessment may have completed remotely")
    assessor.hook = observe_reservation
    assert worker.tick()["status"] == "retry-pending"
    assert worker.tick()["status"] == "retry-pending"
    assert reserved == [1, 2]
    assert store.read("utility-01")["assessmentDays"][NOW.date().isoformat()] == 2
    assert store.read("utility-01")["cases"] == {}


def test_missing_evidence_and_disabled_policy_do_not_reserve_model_budget():
    worker, store, _, context, assessor, time = fixture()
    context.damage = "missing"
    assert worker.tick()["status"] == "insufficient-evidence"
    context.damage = None
    context.policy["monitoring"]["enabled"] = False
    assert worker.tick()["status"] == "disabled"
    assert store.read("utility-01")["assessmentDays"] == {}
    assert assessor.calls == []


def test_budget_is_per_utility_not_per_configuration_and_resets_at_utc_day():
    worker, store, container, context, assessor, time = fixture()
    today = NOW.date().isoformat()
    store.mutate("utility-01", lambda doc: doc["assessmentDays"].update({today: 127}))
    worker.tick()
    worker.configuration_version = 2
    assert worker.tick()["status"] == "daily-assessment-cap-reached"
    two, other_store, _, _, other_assessor, _ = fixture("utility-02", container)
    assert two.tick()["status"] == "potential-concern"
    assert other_store.read("utility-02")["assessmentDays"] == {today: 1}
    # Restart retains the cap; the pending task is not lost and can resume next UTC day.
    restarted = MonitoringWorkflow(CosmosWorkflowStore(container, ["utility-01"]), context, assessor,
                                   utility="utility-01", configuration_version=2,
                                   recipient=APPROVED_RECIPIENT, clock=lambda: time[0])
    assert restarted.tick()["status"] == "daily-assessment-cap-reached"
    time[0] = (NOW + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    assert restarted.tick()["status"] == "potential-concern"
    assert store.read("utility-01")["assessmentDays"] == {
        today: 128, time[0].date().isoformat(): 1,
    }


def test_reservation_cas_retry_charges_once_and_conflict_exhaustion_never_calls_model(monkeypatch):
    worker, store, container, context, assessor, time = fixture()
    original = worker._reserve_assessment
    def reserve_with_conflicts(task_id, token, *, security_reference=None):
        container.conflicts = 2
        return original(task_id, token, security_reference=security_reference)
    monkeypatch.setattr(worker, "_reserve_assessment", reserve_with_conflicts)
    worker.tick()
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["assessmentDays"] == {NOW.date().isoformat(): 1}
    def reserve_exhausted(task_id, token, *, security_reference=None):
        container.conflicts = CAS_ATTEMPTS
        return original(task_id, token, security_reference=security_reference)
    monkeypatch.setattr(worker, "_reserve_assessment", reserve_exhausted)
    time[0] += timedelta(minutes=1)
    with pytest.raises(WorkflowConflict):
        worker.tick()
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["assessmentDays"] == {NOW.date().isoformat(): 1}


def test_concurrent_workers_cannot_reserve_the_last_daily_attempt_twice():
    worker, store, container, context, assessor, time = fixture()
    store.mutate("utility-01", lambda doc: doc["assessmentDays"].update({NOW.date().isoformat(): 127}))
    entered, release = Event(), Event()
    def pause():
        entered.set()
        assert release.wait(10)
    assessor.hook = pause
    other = MonitoringWorkflow(store, context, assessor, utility="utility-01",
                               configuration_version=2, recipient=APPROVED_RECIPIENT,
                               clock=lambda: time[0])
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(worker.tick)
        assert entered.wait(10)
        try:
            assert other.tick()["status"] == "idle"
        finally:
            release.set()
        assert running.result()["status"] == "potential-concern"
    assert other.tick()["status"] == "daily-assessment-cap-reached"
    assert len(assessor.calls) == 1
    assert store.read("utility-01")["assessmentDays"][NOW.date().isoformat()] == 128


def test_old_abandoned_task_expires_visibly_without_execution():
    worker, store, _, context, assessor, time = fixture()
    assessor.failure = True
    response = worker.tick()
    time[0] += timedelta(days=2)
    assessor.failure = False
    worker.tick()
    task = store.read("utility-01")["tasks"][response["taskId"]]
    assert task["status"] == "expired" and task["error"] == "task-too-old"
    assert task["attempts"] == 1 and len(assessor.calls) == 1


def test_identical_measurements_and_model_text_in_two_utilities_stay_isolated():
    one, first_store, container, *_ = fixture()
    two, second_store, *_ = fixture("utility-02", container)
    one.tick()
    two.tick()
    first, second = first_store.read("utility-01"), second_store.read("utility-02")
    assert set(first["cases"]).isdisjoint(second["cases"])
    assert set(first["notifications"]).isdisjoint(second["notifications"])
    assert set(first["tasks"]).isdisjoint(second["tasks"])
    with pytest.raises(ValueError, match="scope"):
        one.signals("utility-02", 15)
    with pytest.raises(ValueError, match="scope"):
        CosmosWorkflowStore(container, ["utility-01"]).read("utility-02")


@pytest.mark.parametrize("damage", ["missing", "stale", "unreviewed", "stale-reading",
                                   "missing-reading", "unavailable", "old-evaluation"])
def test_missing_or_stale_context_and_evidence_are_visibility_not_signals(damage):
    worker, store, _, context, assessor, _ = fixture()
    context.damage = damage
    assert worker.tick()["status"] == "insufficient-evidence"
    response = worker.signals("utility-01", 15)
    assert response["signals"] == []
    assert response["visibility"]["status"] == "insufficient-evidence"
    assert response["visibility"]["details"]
    assert assessor.calls == []
    assert store.read("utility-01")["notifications"] == {}


def test_fresh_limit_breach_with_another_missing_measurement_reaches_existing_case_workflow():
    worker, store, _, context, assessor, _ = fixture()
    context.policy["assets"][0]["limits"].append(
        {"tag": "ClResidual", "unit": "mg/L", "minimum": 0.2, "maximum": 2})
    context.value = 5
    response = worker.tick()
    assert response["status"] == "potential-concern" and len(assessor.calls) == 1
    document = store.read("utility-01")
    assert len(document["cases"]) == len(document["notifications"]) == 1
    case = next(iter(document["cases"].values()))
    assert case["tag"] == "TankLevelPct"
    assert document["visibility"]["details"] == [
        {"code": "reading-missing", "assetId": "tank-01", "tag": "ClResidual"}]


def test_disabled_and_source_outage_are_separate_visibility_and_recover():
    worker, store, _, context, assessor, _ = fixture()
    context.policy["monitoring"]["enabled"] = False
    assert worker.tick()["status"] == "disabled"
    assert worker.signals("utility-01", 15)["visibility"]["status"] == "disabled"
    context.policy["monitoring"]["enabled"] = True
    context.damage = "outage"
    assert worker.tick()["status"] == "context-unavailable"
    assert store.read("utility-01")["scheduler"] == {}
    context.damage = None
    assert worker.tick()["status"] == "potential-concern"
    assert len(assessor.calls) == 1


def test_no_concern_is_not_signal_and_does_not_resolve_operator_incident():
    worker, store, _, _, assessor, time = fixture()
    assessor.outcome = "no-concern"
    assert worker.tick()["status"] == "no-concern"
    assert worker.signals("utility-01", 15)["signals"] == []
    assert store.read("utility-01")["notifications"] == {}
    assessor.outcome = "potential-concern"
    time[0] += timedelta(minutes=1)
    worker.tick()
    assessor.outcome = "no-concern"
    time[0] += timedelta(minutes=1)
    worker.tick()
    state = store.read("utility-01")
    case = next(iter(state["cases"].values()))
    assert case["episodeStatus"] == "no-longer-observed"
    assert case["operatorResolution"] == "not-recorded"
    assert case["kind"] == "potential-concern" and case["incidentStatus"] == "not-confirmed"
    assert len(state["notifications"]) == len(state["followUps"]) == 1


def test_repeated_evidence_polls_update_concern_and_do_not_renotify():
    worker, store, _, _, _, time = fixture()
    worker.tick()
    first = next(iter(store.read("utility-01")["cases"].values()))
    time[0] += timedelta(minutes=1)
    worker.tick()
    state = store.read("utility-01")
    assert len(state["cases"]) == len(state["notifications"]) == 1
    case = next(iter(state["cases"].values()))
    assert case["id"] == first["id"] and case["lastObservedAt"] != first["lastObservedAt"]
    assert next(iter(state["followUps"].values()))["status"] == "pending-mon07"


def test_policy_version_and_condition_are_server_owned_concern_identity():
    worker, store, _, context, assessor, time = fixture()
    worker.tick()
    time[0] += timedelta(minutes=1)
    worker.configuration_version = 2
    worker.tick()
    assert len(store.read("utility-01")["cases"]) == 2
    # A model's own deduplication key is outside MON-01 and cannot enter durable cases.
    assessor.hook = None
    original = assessor.evaluate
    def malicious(joined):
        return {**original(joined), "concernId": "model-controlled"}
    assessor.evaluate = malicious
    time[0] += timedelta(minutes=1)
    assert worker.tick()["status"] == "retry-pending"
    assert len(store.read("utility-01")["cases"]) == 2


def test_measurement_limit_condition_changes_case_but_repeated_evidence_does_not():
    worker, store, _, context, _, time = fixture()
    for value in (5, 96, 5):
        context.value = value
        worker.tick()
        time[0] += timedelta(minutes=1)
    state = store.read("utility-01")
    assert {case["condition"] for case in state["cases"].values()} == {"below-minimum", "above-maximum"}
    assert len(state["cases"]) == len(state["notifications"]) == 2


@pytest.mark.parametrize("minutes", [15, 30, 60])
def test_signals_include_window_boundary_but_not_older_or_future_observations(minutes):
    worker, store, *_ = fixture()
    worker.tick()
    observed = NOW - timedelta(seconds=10)
    at_boundary = observed + timedelta(minutes=minutes)
    assert len(worker.signals("utility-01", minutes, at_boundary)["signals"]) == 1
    assert worker.signals("utility-01", minutes, at_boundary + timedelta(microseconds=1))["signals"] == []
    assert worker.signals("utility-01", minutes, observed - timedelta(microseconds=1))["signals"] == []
    assert worker.signals("utility-01", minutes, at_boundary)["visibility"]["status"] == "stale"


@pytest.mark.parametrize("minutes", [0, 5, 120, True, "15"])
def test_signals_reject_other_windows(minutes):
    worker, *_ = fixture()
    with pytest.raises(ValueError):
        worker.signals("utility-01", minutes)


@pytest.mark.parametrize("status", ["submitted", "delivered", "unknown"])
def test_delivery_is_separate_and_submitted_and_unknown_are_not_resent(status):
    worker, store, *_ = fixture()
    worker.tick()
    calls = []
    def send(entry):
        calls.append(deepcopy(entry))
        return {"status": status}
    sender = SimpleNamespace(send=send)
    assert worker.deliver(sender)["status"] == status
    assert worker.deliver(sender)["status"] == "idle"
    state = store.read("utility-01")
    assert len(calls) == 1 and calls[0]["recipient"] == APPROVED_RECIPIENT
    assert next(iter(state["tasks"].values()))["assessmentStatus"] == "potential-concern"
    assert worker.signals("utility-01", 15)["signals"][0]["notificationStatus"] == status
    assert next(iter(state["notifications"].values()))["status"] == status


def test_notification_severity_is_durable_sent_and_validated_on_read_and_write():
    worker, store, container, _, assessor, _ = fixture()
    evaluate = assessor.evaluate
    assessor.evaluate = lambda joined: {**evaluate(joined), "severity": "critical"}
    worker.tick()
    message_id, entry = next(iter(store.read("utility-01")["notifications"].items()))
    assert entry["severity"] == "critical"
    sent = []
    def send(entry):
        sent.append(entry)
        return {"status": "submitted"}
    worker.deliver(SimpleNamespace(send=send))
    assert sent[0]["severity"] == "critical"
    with pytest.raises(ValueError, match="severity"):
        store.mutate("utility-01", lambda doc: doc["notifications"][message_id].update(severity="none"))
    assert store.read("utility-01")["notifications"][message_id]["severity"] == "critical"
    for invalid in ("none", None):
        container.documents["utility-01"]["notifications"][message_id]["severity"] = invalid
        with pytest.raises(WorkflowUnavailable):
            store.read("utility-01")


def test_missing_sender_is_not_success_and_transport_ambiguity_is_held():
    worker, store, *_ = fixture()
    worker.tick()
    assert worker.deliver()["status"] == "not-configured"
    def send(entry):
        raise TimeoutError("Provider might have accepted")
    assert worker.deliver(SimpleNamespace(send=send))["status"] == "unknown"
    assert worker.deliver(SimpleNamespace(send=send))["status"] == "idle"


@pytest.mark.parametrize("status", ["submitted", "unknown"])
def test_sender_response_object_persists_operation_id_without_resubmitting(status):
    worker, store, *_ = fixture()
    worker.tick()
    operation_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    calls = []
    def send(entry):
        calls.append(entry)
        return {"status": status, "operationId": operation_id}
    sender = SimpleNamespace(send=send)
    assert worker.deliver(sender)["status"] == status
    assert worker.deliver(sender)["status"] == "idle"
    saved = next(iter(store.read("utility-01")["notifications"].values()))
    assert saved["operationId"] == operation_id and saved["status"] == status
    assert len(calls) == 1


@pytest.mark.parametrize("response", ["submitted", {"status": "submitted", "operationId": "not-a-uuid"}])
def test_sender_malformed_response_is_held_unknown(response):
    worker, store, *_ = fixture()
    worker.tick()
    sender = SimpleNamespace(send=lambda entry: response)
    assert worker.deliver(sender)["status"] == "unknown"
    assert worker.deliver(sender)["status"] == "idle"
    assert "operationId" not in next(iter(store.read("utility-01")["notifications"].values()))


def test_receipt_poll_is_one_message_at_a_time_bounded_and_exposes_exhaustion():
    worker, store, _, context, _, time = fixture()
    context.value = 5
    worker.tick()
    time[0] += timedelta(minutes=1)
    context.value = 96
    worker.tick()
    calls = []
    def send(entry):
        return {"status": "submitted", "operationId": entry["messageId"]}
    def status(operation_id):
        calls.append(operation_id)
        return {"status": "submitted", "operationId": operation_id,
                "serviceStatus": "NotStarted" if len(calls) == 1 else "Running"}
    sender = SimpleNamespace(send=send, status=status)
    worker.deliver(sender)
    worker.deliver(sender)
    for attempts in (1, 2, 3):
        response = worker.poll(sender)
        assert response["status"] == "submitted" and response["pollAttempts"] == attempts
        assert response["pollExhausted"] is (attempts == 3)
        assert len(calls) == attempts
    entries = worker.signals("utility-01", 15)["notifications"]
    first = next(entry for entry in entries if entry["operationId"] == calls[0])
    assert first["serviceStatus"] == "Running" and first["pollExhausted"] is True
    assert first["pollAttempts"] == 3 and first["held"] is False
    # The next call may check the other message, never the exhausted one.
    response = worker.poll(sender)
    assert len(calls) == 4 and calls[-1] != calls[0] and response["pollAttempts"] == 1
    for _ in range(2):
        worker.poll(sender)
    assert worker.poll(sender) == {"status": "idle", "messageId": None}
    assert len(calls) == 6 and worker.deliver(sender)["status"] == "idle"
    # A worker lost during its third reserved check is held unknown, not left submitted.
    def abandoned_third_check(document):
        entry = document["notifications"][calls[0]]
        entry["pollLease"] = {"token": "lost-poller", "until": (time[0] - timedelta(seconds=1)).isoformat()}
    store.mutate("utility-01", abandoned_third_check)
    expired = worker.poll(sender)
    assert expired["status"] == "unknown" and expired["held"] is True
    assert expired["pollAttempts"] == 3 and expired["pollExhausted"] is True
    assert len(calls) == 6 and worker.deliver(sender)["status"] == "idle"


def test_terminal_or_ambiguous_receipts_are_held_without_automatic_resend_or_inferred_delivery():
    for service_status in ("Succeeded", "Failed", "Canceled", "unknown", "HTTP-503", "timeout"):
        worker, store, *_ = fixture()
        worker.tick()
        sends, checks = [], []
        def send(entry):
            sends.append(entry)
            return {"status": "submitted", "operationId": entry["messageId"]}
        def status(operation_id):
            checks.append(operation_id)
            if service_status == "timeout":
                raise TimeoutError("Receipt read ambiguous")
            return {
                "operationId": operation_id, "serviceStatus": service_status,
                "status": ("failed" if service_status in ("Failed", "Canceled")
                           else "unknown" if service_status in ("unknown", "HTTP-503") else "submitted"),
            }
        sender = SimpleNamespace(send=send, status=status)
        worker.deliver(sender)
        response = worker.poll(sender)
        expected = ("submitted" if service_status == "Succeeded"
                    else "failed" if service_status in ("Failed", "Canceled") else "unknown")
        assert response["status"] == expected and response["status"] != "delivered"
        assert response["held"] is (expected != "submitted")
        assert response["serviceStatus"] == ("unknown" if service_status == "timeout" else service_status)
        assert worker.poll(sender)["status"] == "idle"
        assert worker.deliver(sender)["status"] == "idle"
        assert len(sends) == len(checks) == 1
        entry = worker.signals("utility-01", 15)["notifications"][0]
        assert entry["serviceStatus"] == response["serviceStatus"]
        assert entry["pollAttempts"] == 1 and entry["pollExhausted"] is False


def test_concurrent_delivery_claims_prevent_duplicate_send():
    worker, store, *_ = fixture()
    worker.tick()
    entered, release = Event(), Event()
    calls = []
    def send(entry):
        calls.append(entry)
        entered.set()
        assert release.wait(10)
        return {"status": "submitted"}
    sender = SimpleNamespace(send=send)
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(worker.deliver, sender)
        assert entered.wait(10)
        try:
            assert worker.deliver(sender)["status"] == "idle"
        finally:
            release.set()
        assert running.result()["status"] == "submitted"
    assert len(calls) == 1


def test_expired_delivery_lease_is_unknown_not_automatically_replayed():
    worker, store, _, _, _, time = fixture()
    worker.tick()
    def crashed(document):
        entry = next(iter(document["notifications"].values()))
        entry.update(status="sending", attempts=1, lease={
            "token": "lost-worker", "until": (NOW - timedelta(seconds=1)).isoformat()})
    store.mutate("utility-01", crashed)
    calls = []
    assert worker.deliver(SimpleNamespace(send=lambda entry: calls.append(entry)))["status"] == "idle"
    assert calls == []
    assert next(iter(store.read("utility-01")["notifications"].values()))["status"] == "unknown"


def test_definitive_delivery_failure_retries_are_bounded():
    worker, store, *_ = fixture()
    worker.tick()
    sender = SimpleNamespace(send=lambda entry: {"status": "failed"})
    assert [worker.deliver(sender)["status"] for _ in range(4)] == ["failed", "failed", "failed", "idle"]
    assert next(iter(store.read("utility-01")["notifications"].values()))["attempts"] == 3


def test_only_explicit_server_approved_recipient_and_utc_clocks_are_accepted():
    worker, store, _, context, assessor, _ = fixture()
    with pytest.raises(ValueError, match="recipient"):
        MonitoringWorkflow(store, context, assessor, utility="utility-01", configuration_version=1,
                           recipient=context.policy["notifications"]["recipients"][0])
    with pytest.raises(ValueError, match="UTC"):
        worker.signals("utility-01", 15, NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        CosmosWorkflowStore(MemoryContainer(), "utility-01")


@pytest.mark.parametrize("endpoint", [
    "http://cosmos-target-abc.documents.azure.com",
    "https://cosmos-target-abc.documents.azure.com.evil.test",
    "https://cosmos-target-abc.documents.azure.com/dbs/target",
    "https://user@cosmos-target-abc.documents.azure.com",
    "https://cosmos-target-abc.documents.azure.com:444",
    "https://cosmos-target-abc.documents.azure.com?fallback=public",
])
def test_private_endpoint_is_strict(endpoint):
    with pytest.raises(ValueError):
        PrivateWorkflowContainer(endpoint, None)


def transport(monkeypatch, *, status=200, raw=None, connect_error=None):
    calls = []
    response = SimpleNamespace(status=status, read=lambda limit: (raw or b"{}")[:limit])
    class Connection:
        def __init__(self, host, **kwargs):
            calls.append(("construct", host))
        def connect(self):
            calls.append(("private-tls",))
            if connect_error:
                raise connect_error
        def request(self, method, path, body=None, headers=None):
            calls.append(("request", method, path, body, headers))
        def getresponse(self):
            return response
        def close(self):
            calls.append(("close",))
    def token(scope):
        calls.append(("token", scope))
        return SimpleNamespace(token="fixture-managed-identity")
    monkeypatch.setattr(monitoring_state, "PrivateConnection", Connection)
    container = PrivateWorkflowContainer("https://cosmos-target-abc.documents.azure.com",
                                         SimpleNamespace(get_token=token))
    return container, calls


def test_transport_verifies_private_tls_before_token_and_binds_partition_and_etag(monkeypatch):
    container, calls = transport(monkeypatch)
    container.operation("PUT", "utility-01", {"id": "workflow", "utilityId": "utility-01"}, '"etag-1"')
    assert [item[0] for item in calls] == ["construct", "private-tls", "token", "request", "close"]
    request = calls[3]
    assert request[1:3] == ("PUT", "/dbs/target/colls/monitoring-workflow/docs/workflow")
    assert request[4]["If-Match"] == '"etag-1"'
    assert json.loads(request[4]["x-ms-documentdb-partitionkey"]) == ["utility-01"]
    assert "fixture-managed-identity" in request[4]["Authorization"]
    blocked, calls = transport(monkeypatch, connect_error=OSError("Private network unavailable"))
    with pytest.raises(WorkflowUnavailable):
        blocked.operation("GET", "utility-01")
    assert [item[0] for item in calls] == ["construct", "private-tls", "close"]


@pytest.mark.parametrize("method,body,etag", [
    ("DELETE", None, None), ("PATCH", {}, None),
    ("POST", {"id": "workflow", "utilityId": "utility-02"}, None),
    ("PUT", {"id": "workflow", "utilityId": "utility-01"}, None),
    ("PUT", {"id": "workflow", "utilityId": "utility-01"}, "*"),
    ("GET", {}, None),
])
def test_transport_rejects_broad_operations_or_cross_partition_writes(monkeypatch, method, body, etag):
    container, calls = transport(monkeypatch)
    with pytest.raises(ValueError):
        container.operation(method, "utility-01", body, etag)
    assert calls == []


@pytest.mark.parametrize("status,exception", [(404, KeyError), (409, WorkflowConflict),
                                             (412, WorkflowConflict), (429, WorkflowUnavailable)])
def test_transport_explicit_http_failures(monkeypatch, status, exception):
    container, _ = transport(monkeypatch, status=status)
    with pytest.raises(exception):
        container.operation("GET", "utility-01")


@pytest.mark.parametrize("raw", [b'{"same":1,"same":2}', b'{"value":NaN}', b"not-json",
                                b"x" * (monitoring_state.MAX_BYTES + 1)],
                         ids=["duplicate-keys", "non-finite", "invalid-json", "oversize"])
def test_transport_rejects_oversize_or_ambiguous_responses(monkeypatch, raw):
    container, calls = transport(monkeypatch, raw=raw)
    with pytest.raises(WorkflowUnavailable):
        container.operation("GET", "utility-01")
    assert calls[-1] == ("close",)


def test_transport_rejects_oversize_write_before_opening_connection(monkeypatch):
    container, calls = transport(monkeypatch)
    with pytest.raises(WorkflowCapacity):
        container.operation("POST", "utility-01", {
            "id": "workflow", "utilityId": "utility-01", "extra": "x" * monitoring_state.MAX_BYTES})
    assert calls == []
