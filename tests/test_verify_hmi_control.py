import copy
from datetime import datetime, timezone
import uuid

import pytest

import verify_hmi_control as control

START = datetime(2026, 11, 25, 18, tzinfo=timezone.utc)
END = datetime(2026, 11, 25, 18, 10, tzinfo=timezone.utc)


def evidence():
    audits, processes = [], []
    for minute, value in ((1, 1.3), (4, 1.2)):
        request = str(uuid.uuid4())
        for second, result in ((0, "intent"), (1, "200")):
            audits.append([str(uuid.uuid4()), f"2026-11-25T18:0{minute}:0{second}Z",
                           control.USERNAME, result, "10.250.0.2", request, "ClDoseSetpoint", value])
        processes.append([str(uuid.uuid4()), f"2026-11-25T18:0{minute}:45Z", value, value, value])
    return audits, processes


def test_requires_human_intent_completion_process_response_and_restoration():
    audits, processes = evidence()
    report = control.verify_rows(audits, processes, START, END)
    assert report["operatorControlVerified"] is True
    assert report["restoredBaseline"] == 1.2
    assert report["agentControlPosted"] is False and report["physicalEquipmentAcceptance"] is False
    assert report["commands"][0]["processEvidence"]["Setpoint"] == 1.3


@pytest.mark.parametrize("change", ["missing-intent", "failed", "actor", "source", "tag", "value",
                                  "request", "duplicate", "late", "missing-response",
                                  "wrong-dose", "no-response", "no-restore", "nan"])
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
        processes[0][1] = "2026-11-25T18:05:45Z"
    elif change == "missing-response":
        processes.pop(0)
    elif change == "wrong-dose":
        processes[0][3] = 1.2
    elif change == "no-response":
        processes[0][4] = 0.9
    elif change == "no-restore":
        audits = audits[:2]
    else:
        processes[0][4] = float("nan")
    with pytest.raises((ValueError, RuntimeError)):
        control.verify_rows(audits, processes, START, END)
