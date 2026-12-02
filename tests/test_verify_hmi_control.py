import copy
from datetime import datetime, timezone
import uuid

import pytest

import verify_hmi_control as control

START = datetime(2026, 11, 25, 18, tzinfo=timezone.utc)
END = datetime(2026, 11, 25, 18, 10, tzinfo=timezone.utc)


def evidence():
    audits = []
    processes = [[str(uuid.uuid4()), "2026-11-25T18:00:45Z", 1.2, 1.2, 1.2, 0]]
    for minute, value in ((1, 1.3), (4, 1.2)):
        request = str(uuid.uuid4())
        for second, result in ((0, "intent"), (1, "200")):
            audits.append([str(uuid.uuid4()), f"2026-11-25T18:0{minute}:0{second}Z",
                           control.operator_username(), result, "10.250.0.2", request, "ClDoseSetpoint", value])
        processes.append([str(uuid.uuid4()), f"2026-11-25T18:0{minute}:45Z", value, value, 1.21, 0])
    return audits, processes


def test_requires_human_intent_completion_process_response_and_restoration():
    audits, processes = evidence()
    report = control.verify_rows(audits, processes, START, END)
    assert report["operatorControlVerified"] is True
    assert report["restoredBaseline"] == 1.2
    assert report["agentControlPosted"] is False and report["physicalEquipmentAcceptance"] is False
    assert report["commands"][0]["processEvidence"]["Setpoint"] == 1.3
    assert report["risingChlorineEvidence"]["Residual"] == 1.21
    assert report["chlorineSettledVerified"] is False


def test_both_control_queries_forward_the_optional_diagnostic_sink(monkeypatch):
    audits, processes = evidence()
    sink = lambda receipt: None
    columns = []

    def query(identity, workspace, text, **kwargs):
        assert kwargs["on_diagnostic"] is sink
        columns.append(kwargs["columns"])
        return audits if kwargs["columns"] == control.AUDIT_COLUMNS else processes

    monkeypatch.setattr(control.verify_ingestion, "query", query)
    report = control.check(None, "workspace", START, END, on_diagnostic=sink)
    assert report["operatorControlVerified"] is True
    assert columns == [control.AUDIT_COLUMNS, control.PROCESS_COLUMNS]


def test_actual_slow_simulator_response_is_accepted_without_claiming_settling():
    from target.plant import step
    audits, processes = evidence()
    level, residual = 50, 1.2
    for _ in range(120):
        level, residual, _ = step(level, residual, {"PumpState": 0, "DoseRate": 1.3})
    processes[1][1] = "2026-11-25T18:03:01Z"
    processes[1][4] = round(residual, 2)
    for _ in range(60):
        level, residual, _ = step(level, residual, {"PumpState": 0, "DoseRate": 1.2})
    processes[2][4] = round(residual, 2)
    report = control.verify_rows(audits, processes, START, END)
    assert report["risingChlorineEvidence"]["Residual"] < 1.3
    assert report["commands"][1]["processEvidence"]["Residual"] > 1.2
    assert report["restoredBaseline"] == 1.2 and report["chlorineSettledVerified"] is False


def test_slow_sensor_trend_can_follow_the_immediate_output_response():
    audits, processes = evidence()
    audits[2][1], audits[3][1] = "2026-11-25T18:08:00Z", "2026-11-25T18:08:01Z"
    processes[1][4] = 1.2
    processes[2][1] = "2026-11-25T18:08:45Z"
    processes.append([str(uuid.uuid4()), "2026-11-25T18:05:00Z", 1.3, 1.3, 1.22, 0])
    report = control.verify_rows(audits, processes, START, END)
    assert report["commands"][0]["processEvidence"]["Residual"] == 1.2
    assert report["risingChlorineEvidence"]["Residual"] == 1.22


@pytest.mark.parametrize("change", ["missing-intent", "failed", "actor", "source", "tag", "value",
                                  "request", "duplicate", "late", "missing-response",
                                  "wrong-dose", "no-response", "no-restore", "nan", "no-baseline", "mode"])
def test_incomplete_or_unrelated_actions_never_accept_control(change):
    audits, processes = copy.deepcopy(evidence())
    if change == "missing-intent":
        audits.pop(0)
    elif change == "failed":
        audits[1][3] = "500"
    elif change == "actor":
        audits[1][2] = "another-user"
    elif change == "source":
        audits[1][4] = "10.50.2.5"
    elif change == "tag":
        audits[1][6] = "PumpOverride"
    elif change == "value":
        audits[1][7] = 2
    elif change == "request":
        audits[1][5] = str(uuid.uuid4())
    elif change == "duplicate":
        audits[1][0] = audits[0][0]
    elif change == "late":
        processes[1][1] = "2026-11-25T18:05:45Z"
    elif change == "missing-response":
        processes.pop(1)
    elif change == "wrong-dose":
        processes[1][3] = 1.2
    elif change == "no-response":
        processes[1][4] = 1.2
    elif change == "no-restore":
        audits = audits[:2]
    elif change == "no-baseline":
        processes.pop(0)
    elif change == "mode":
        processes[1][5] = 1
    else:
        processes[1][4] = float("nan")
    with pytest.raises((ValueError, RuntimeError)):
        control.verify_rows(audits, processes, START, END)
