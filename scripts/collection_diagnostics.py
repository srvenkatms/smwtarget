"""Read bounded collector failure metadata without changing site configuration."""
import argparse
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import sqlite3
import subprocess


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
        lines = sorted(set(line.strip()[:250] for line in logs.splitlines() if
            'File "/app/target/modbus_proxy.py"' in line or "Error:" in line or "Exception:" in line))
        return {"role": "plant", "from": first.isoformat(), "through": last.isoformat(),
                "boundaryTimeouts": logs.count("TimeoutError"),
                "forwardTracebacks": logs.count("in forward"), "handleTracebacks": logs.count("in handle"),
                "exceptionLocations": lines[:10], "additionalUniqueErrors": len(lines) > 10}
    if config["role"] != "gateway":
        raise ValueError("Only the declared plant boundary and DMZ collector have this diagnostic")
    state = json.loads(command("docker", "inspect", "--format",
        '{"image":{{json .Config.Image}},"user":{{json .Config.User}},"running":{{json .State.Running}}}',
        "target-collector"))
    if state != {"image": config["runtimeImage"], "user": "10001:10001", "running": True}:
        raise ValueError("Collector image, actual identity or running state differs")
    logs = command("docker", "logs", "--since", first.isoformat(), "--until", last.isoformat(),
                   "--tail", "5000", "target-collector")
    errors = sorted(set(line[:300] for line in logs.splitlines() if
        "Error:" in line or "Exception:" in line or "No response received" in line))
    with closing(sqlite3.connect("file:/var/lib/target/outbox.db?mode=ro", uri=True)) as database:
        pending = database.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {"role": "gateway", "from": first.isoformat(), "through": last.isoformat(),
        "plantErrors": logs.count("Process collection failed"),
        "hmiErrors": logs.count("HMI audit collection failed"),
        "exceptionLines": errors[:6], "additionalUniqueErrors": len(errors) > 6,
        "pendingNow": pending, "cloudFaultRuleAbsent": "smwtarget-cloud-loss-" not in
        command("/usr/sbin/iptables", "-S", "OUTPUT"),
        "cloudReplayVerified": False, "nativeSecurityEventIngestionVerified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from", dest="start", required=True)
    parser.add_argument("--through", dest="end", required=True)
    args = parser.parse_args()
    print(json.dumps(inspect(json.loads(Path("/opt/target/config.json").read_text()), args.start, args.end)))
