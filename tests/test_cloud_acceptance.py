from datetime import datetime, timedelta, timezone
import hashlib
import json
from types import SimpleNamespace
import uuid

import pytest

import cloud_acceptance as cloud
import cloud_loss_guest as guest

START = datetime(2026, 11, 24, tzinfo=timezone.utc)


def observations():
    return [(str(identity := uuid.uuid4()), json.dumps({
        "EventId": str(identity), "Source": source, "Kind": kind,
        "ObservedAt": (START + timedelta(seconds=index * 10)).isoformat(),
        "TimeGenerated": (START + timedelta(seconds=index * 10)).isoformat(),
    })) for index in range(96) for source, kind in (("plant", "process"), ("hmi", "hmi-health"))]


def cloud_rows(events):
    return [[identity, 1, (event := json.loads(body))["Source"], event["Kind"], event["ObservedAt"]]
            for identity, body in events]


def test_every_original_identity_and_source_must_arrive_without_count_inflation():
    events = observations()
    evidence = guest.summarize(events, START)
    rows = cloud_rows(events)
    assert cloud.match_replay(rows, evidence) == (True, 192)
    rows[0][1] = 3
    assert cloud.match_replay(rows, evidence) == (True, 194)
    assert cloud.match_replay(rows[:-1], evidence)[0] is False
    rows[-1][0] = str(uuid.uuid4())
    assert cloud.match_replay(rows, evidence)[0] is False


@pytest.mark.parametrize("failure", ["short", "missing-source", "changed-id", "local-error"])
def test_short_or_broken_local_collection_cannot_prove_powered_site_continuity(failure):
    events = observations()
    if failure == "short":
        events = events[:100]
    elif failure == "missing-source":
        events = events[::2]
    elif failure == "changed-id":
        events[0] = (str(uuid.uuid4()), events[0][1])
    else:
        events.append((str(uuid.uuid4()), json.dumps({
            "Source": "edge", "Kind": "collection-error", "ObservedAt": START.isoformat()})))
    with pytest.raises((ValueError, RuntimeError)):
        guest.summarize(events, START)


def test_query_uses_original_observation_window_not_replay_time():
    evidence = guest.summarize(observations(), START)
    query = cloud.replay_query(evidence)
    assert evidence["from"] in query and evidence["through"] in query
    with pytest.raises(ValueError, match="fifteen-minute"):
        cloud.replay_query({**evidence, "through": (START + timedelta(seconds=899)).isoformat()})


def test_cleanup_after_fault_failure_leaves_no_rule_and_stops_timer_only_after_absence(monkeypatch):
    calls = []
    responses = iter([0, 0, 1, 0])
    def command(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=next(responses), stdout="")
    monkeypatch.setattr(guest, "command", command)
    guest.restore("123-1")
    assert "-D" in calls[1] and "-C" in calls[2]
    assert calls[-1] == ("systemctl", "stop", "target-cloud-loss-123-1.timer")
    assert "--uid-owner" in calls[0] and "10002" in calls[0] and "10.60.2.0/24" in calls[0]


def test_failed_rule_removal_keeps_independent_recovery_armed(monkeypatch):
    calls = []
    def command(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout="")
    monkeypatch.setattr(guest, "command", command)
    with pytest.raises(RuntimeError, match="timer was left armed"):
        guest.restore("123-1")
    assert all(call[0] != "systemctl" for call in calls)


def test_guest_always_restores_if_continuity_check_fails_after_inserting_fault(monkeypatch):
    calls = []
    monkeypatch.setattr(guest.socket, "getaddrinfo", lambda *args, **kwargs: [(None, None, None, None, ("10.60.2.10", 443))])
    def command(*args, **kwargs):
        calls.append(args)
        if args[0] == "docker":
            user = "10002:10001" if args[-1] == "target-relay" else "10001:10001"
            return SimpleNamespace(stdout=json.dumps({"user": user, "image": "pinned", "network": "host",
                                                      "running": True, "restarting": False}))
        return SimpleNamespace(stdout="", returncode=0)
    monkeypatch.setattr(guest, "command", command)
    monkeypatch.setattr(guest, "rows", lambda: [])
    monkeypatch.setattr(guest.time, "sleep", lambda seconds: None)
    clock = iter((0, 960))
    monkeypatch.setattr(guest.time, "monotonic", lambda: next(clock))
    restored = []
    monkeypatch.setattr(guest, "restore", lambda reference: restored.append(reference))
    with pytest.raises(RuntimeError, match="fifteen minutes"):
        guest.exercise({"role": "gateway", "dceEndpoint": "https://private.example", "runtimeImage": "pinned"}, "123-1")
    timer = next(index for index, call in enumerate(calls) if call[0] == "systemd-run")
    insertion = next(index for index, call in enumerate(calls) if "-I" in call)
    assert timer < insertion and restored == ["123-1"]
