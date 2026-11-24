"""Bounded relay-only private-cloud loss; never interrupts local PLC/HMI traffic."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shlex
import socket
import sqlite3
import subprocess
import time
from urllib.parse import urlsplit
import uuid

ROOT = Path("/opt/target")
DATABASE = Path("/var/lib/target/outbox.db")
DURATION = 960
IPTABLES = "/usr/sbin/iptables"


def command(*args, allowed=(0,)):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode not in allowed:
        raise RuntimeError(f"Cloud-loss command failed: {args[0]} (exit {result.returncode}); output withheld")
    return result


def rows():
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True, timeout=30)) as database:
        return database.execute("SELECT id, body FROM events").fetchall()


def summarize(events, started):
    observed = {("plant", "process"): [], ("hmi", "hmi-health"): []}
    ids = []
    for event_id, body in events:
        event = json.loads(body)
        stamp = datetime.fromisoformat(event["ObservedAt"])
        if stamp.tzinfo is None:
            raise ValueError("Outbox has an unzoned observation")
        if stamp < started:
            continue
        if event["Source"] == "edge" and event["Kind"] == "collection-error":
            raise RuntimeError("Local PLC/HMI collection failed during cloud loss")
        key = (event["Source"], event["Kind"])
        if key not in observed:
            continue
        if (str(uuid.UUID(event_id)) != event_id or event_id != event["EventId"]
                or event["ObservedAt"] != event["TimeGenerated"]):
            raise ValueError("Durable event identity or original observation changed")
        ids.append(event_id)
        observed[key].append(stamp)
    if len(set(ids)) != len(ids):
        raise ValueError("Outbox identities are not unique")
    sources = []
    for (source, kind), stamps in observed.items():
        if len(stamps) < 60 or (max(stamps) - min(stamps)).total_seconds() < 900:
            raise RuntimeError("Local source did not continue throughout at least fifteen minutes of cloud loss")
        sources.append({"source": source, "kind": kind, "records": len(stamps)})
    return {"records": len(ids), "eventIdsSha256": hashlib.sha256("\n".join(sorted(ids)).encode()).hexdigest(),
            "from": started.isoformat(), "through": max(stamp for values in observed.values() for stamp in values).isoformat(),
            "sources": sources}


def rule(reference):
    return ("-d", "10.60.2.0/24", "-p", "tcp", "--dport", "443",
            "-m", "owner", "--uid-owner", "10002",
            "-m", "comment", "--comment", f"smwtarget-cloud-loss-{reference}", "-j", "REJECT")


def restore(reference):
    arguments = rule(reference)
    if command(IPTABLES, "-w", "30", "-C", "OUTPUT", *arguments, allowed=(0, 1)).returncode == 0:
        command(IPTABLES, "-w", "30", "-D", "OUTPUT", *arguments)
    if command(IPTABLES, "-w", "30", "-C", "OUTPUT", *arguments, allowed=(0, 1)).returncode != 1:
        raise RuntimeError("Relay cloud rule remains; independent recovery timer was left armed")
    command("systemctl", "stop", f"target-cloud-loss-{reference}.timer")


def rejected_packets(reference):
    found = []
    for line in command("/usr/sbin/iptables-save", "-c", "-t", "filter").stdout.splitlines():
        match = re.match(r"^\[([0-9]+):[0-9]+\] ", line)
        if match and f"smwtarget-cloud-loss-{reference}" in shlex.split(line):
            found.append(int(match[1]))
    if len(found) != 1 or found[0] < 1:
        raise RuntimeError("No actual relay private-cloud packets were rejected")
    return found[0]


def exercise(config, reference):
    if not re.fullmatch(r"[1-9][0-9]{0,17}-[1-9][0-9]{0,17}", reference):
        raise ValueError("An exact immutable run reference is required")
    if config.get("role") != "gateway":
        raise ValueError("Only the single declared DMZ edge can run this check")
    endpoint = urlsplit(config["dceEndpoint"])
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.port not in (None, 443):
        raise ValueError("The reviewed ingestion endpoint must use HTTPS")
    addresses = {address[4][0] for address in socket.getaddrinfo(endpoint.hostname, 443, type=socket.SOCK_STREAM)}
    if not addresses or any(ipaddress.ip_address(address) not in ipaddress.ip_network("10.60.2.0/24")
                            for address in addresses):
        raise ValueError("Ingestion does not resolve exclusively to the declared private endpoints")
    for name in ("target-collector", "target-relay"):
        state = json.loads(command("docker", "inspect", "--format",
            '{"user":{{json .Config.User}},"image":{{json .Config.Image}},"network":{{json .HostConfig.NetworkMode}},'
            '"running":{{json .State.Running}},"restarting":{{json .State.Restarting}}}', name).stdout)
        expected_user = "10002:10001" if name == "target-relay" else "10001:10001"
        if (state["user"] != expected_user or state["image"] != config["runtimeImage"]
                or state["network"] != "host" or not state["running"] or state["restarting"]):
            raise ValueError("Named collector/relay identity, pinned image or host networking differs")
    if "smwtarget-cloud-loss-" in command(IPTABLES, "-S", "OUTPUT").stdout:
        raise RuntimeError("Another cloud-loss rule exists; wait for its independent recovery")
    for _ in range(30):
        if not rows():
            break
        time.sleep(2)
    else:
        raise RuntimeError("Outbox was not draining before the controlled fault")
    arguments = rule(reference)
    command("systemd-run", "--quiet", "--collect", f"--unit=target-cloud-loss-{reference}",
            "--on-active=20m", "--timer-property=AccuracySec=1s",
            IPTABLES, "-w", "30", "-D", "OUTPUT", *arguments)
    try:
        command(IPTABLES, "-w", "30", "-I", "OUTPUT", "1", *arguments)
        started = datetime.now(timezone.utc)
        clock = time.monotonic()
        time.sleep(DURATION)
        elapsed = time.monotonic() - clock
        if elapsed < DURATION:
            raise RuntimeError("Cloud-loss observation ended early")
        evidence = summarize(rows(), started)
        packets = rejected_packets(reference)
    finally:
        restore(reference)
    for _ in range(150):
        if not rows():
            break
        time.sleep(2)
    else:
        raise RuntimeError("Cloud restored, but durable outbox did not drain within five minutes")
    return {"role": "gateway", "operation": "accept-cloud-loss", "outageSeconds": elapsed,
            "rejectedPackets": packets, "ruleRemoved": True, "outboxDrained": True,
            "queued": evidence, "humanControlVerified": False,
            "cloudReplayVerified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True)
    args = parser.parse_args()
    print(json.dumps(exercise(json.loads((ROOT / "config.json").read_text()), args.reference)))
