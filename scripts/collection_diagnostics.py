"""Read bounded collector failure metadata without changing site configuration."""
import argparse
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3
import subprocess


def classify(logs):
    observed = set(re.findall(r"\b([A-Z][A-Za-z0-9_]*(?:Error|Exception)):", logs))
    allowed = {"ConnectionError", "ConnectionException", "ModbusIOException", "TimeoutError",
               "SSLError", "URLError", "HTTPError", "SSLCertVerificationError", "FileNotFoundError",
               "PermissionError", "RuntimeError", "ValueError", "JSONDecodeError"}
    return {"failureTypes": sorted(observed & allowed), "unclassifiedFailureTypes": bool(observed - allowed),
            "errorCategories": [category for category in (
                "connection unexpectedly closed", "timed out", "connection refused", "stale")
                if category in logs.lower()]}


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"Collector diagnostic command failed: {args[0]}; output withheld")
    return result.stdout + result.stderr


def inspect(config, start, end):
    first, last = datetime.fromisoformat(start), datetime.fromisoformat(end)
    if first.tzinfo is None or last.tzinfo is None or not 0 < (last - first).total_seconds() <= 3600:
        raise ValueError("An explicit zoned diagnostic window of at most one hour is required")
    if config["role"] == "plant":
        logs = command("docker", "logs", "--since", first.isoformat(), "--until", last.isoformat(),
                       "--tail", "5000", "target-boundary")
        locations = sorted(set(re.findall(
            r'File "/app/target/modbus_proxy.py", line ([0-9]+), in (handle|forward|read_frame)\b', logs)))
        return {"role": "plant", "from": first.isoformat(), "through": last.isoformat(),
                "boundaryTimeouts": logs.count("TimeoutError"),
                "forwardTracebacks": logs.count("in forward"), "handleTracebacks": logs.count("in handle"),
                "codeLocations": [{"line": int(line), "function": name} for line, name in locations],
                **classify(logs)}
    if config["role"] != "gateway":
        raise ValueError("Only the declared plant boundary and DMZ collector have this diagnostic")
    state = json.loads(command("docker", "inspect", "--format",
        '{"image":{{json .Config.Image}},"user":{{json .Config.User}},"running":{{json .State.Running}}}',
        "target-collector"))
    if state != {"image": config["runtimeImage"], "user": "10001:10001", "running": True}:
        raise ValueError("Collector image, actual identity or running state differs")
    logs = command("docker", "logs", "--since", first.isoformat(), "--until", last.isoformat(),
                   "--tail", "5000", "target-collector")
    with closing(sqlite3.connect("file:/var/lib/target/outbox.db?mode=ro", uri=True)) as database:
        pending = database.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {"role": "gateway", "from": first.isoformat(), "through": last.isoformat(),
        "plantErrors": logs.count("Process collection failed"),
        "hmiErrors": logs.count("HMI audit collection failed"),
        **classify(logs),
        "pendingNow": pending, "cloudFaultRuleAbsent": "smwtarget-cloud-loss-" not in
        command("/usr/sbin/iptables", "-S", "OUTPUT"),
        "cloudReplayVerified": False, "nativeSecurityEventIngestionVerified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from", dest="start", required=True)
    parser.add_argument("--through", dest="end", required=True)
    args = parser.parse_args()
    print(json.dumps(inspect(json.loads(Path("/opt/target/config.json").read_text()), args.start, args.end)))
