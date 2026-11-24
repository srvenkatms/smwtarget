"""Verify deployed read-only relay and unauthenticated HMI boundaries without control changes."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import ssl
import sqlite3
import subprocess
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

EDGE_PROBE = """
import json, os, socket
from pymodbus.client import ModbusTcpClient
if os.geteuid() != 10002 or os.getegid() != 10001:
    raise RuntimeError("Boundary proof did not run as the actual relay identity")
with ModbusTcpClient("10.50.1.4", port=502, timeout=5) as client:
    before = client.read_holding_registers(0, count=22, slave=1)
    if before.isError():
        raise RuntimeError("Cannot establish real read-only access")
    attempts = {
        "sameValueFc6": client.write_register(10, before.registers[10], slave=1),
        "sameValueFc16": client.write_registers(10, before.registers[10:12], slave=1),
        "forbiddenFc1": client.read_coils(0, count=1, slave=1),
        "forbiddenFc4": client.read_input_registers(0, count=1, slave=1),
    }
    if any(not result.isError() or getattr(result, "exception_code", None) != 1
           for result in attempts.values()):
        raise RuntimeError("Relay did not receive explicit IllegalFunction for every denied request")
    after = client.read_holding_registers(0, count=22, slave=1)
    if after.isError() or before.registers[10:15] != after.registers[10:15]:
        raise RuntimeError("Control setpoints changed during the same-value denial checks")
for port in (1502, 8080):
    try:
        connection = socket.create_connection(("10.50.1.4", port), timeout=3)
    except OSError:
        continue
    connection.close()
    raise RuntimeError("Relay can bypass the local protocol boundary")
print(json.dumps({"role":"gateway", "relayUid":os.geteuid(), "actualReadVerified":True,
                 "explicitFunctionDenials":list(attempts), "setpointsUnchanged":True,
                 "rawPlcAndAdminDenied":True, "humanControlVerified":False}))
"""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def guest(config, *, ensure_idle=False):
    if ensure_idle:
        if config["role"] != "hmi":
            raise ValueError("Only the HMI has the authoritative local session audit")
        since = datetime.now(timezone.utc) - timedelta(minutes=16)
        with closing(sqlite3.connect("file:/var/lib/target/audit.db?mode=ro", uri=True)) as database:
            for (body,) in database.execute("SELECT body FROM audit"):
                event = json.loads(body)
                payload = json.loads(event["Payload"])
                if (datetime.fromisoformat(event["ObservedAt"]) >= since and payload.get("result") == 200
                        and (payload.get("action") or {}).get("operation") == "sign-in"):
                    raise RuntimeError("Recent successful operator login: postpone component faults until the operator is idle")
        return {"role": "hmi", "noRecentOperatorLogin": True, "humanControlVerified": False}
    if config["role"] == "gateway":
        result = subprocess.run(["docker", "exec", "--user", "10002:10001", "target-relay",
                                 "python", "-c", EDGE_PROBE], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("Actual relay boundary denial failed; no write/control acceptance inferred")
        return json.loads(result.stdout)
    if config["role"] != "hmi":
        raise ValueError("Only HMI and edge roles have this fixed boundary check")
    context = ssl.create_default_context(cafile="/opt/target/secrets/ca.pem")
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    denials = {}
    for path, body in (("/values", None), ("/setpoint", b"{}"), ("/audit", None)):
        request = Request("https://10.50.2.4" + path, data=body,
                          headers={"Content-Type": "application/json", "X-SSL-Client-Verify": "SUCCESS"})
        try:
            with opener.open(request, timeout=10):
                raise RuntimeError("Unauthenticated HMI request unexpectedly succeeded")
        except HTTPError as error:
            if error.code not in (401, 403):
                raise RuntimeError(f"HMI denial returned unexpected HTTP {error.code}") from None
            denials[path] = error.code
    return {"role": "hmi", "unauthenticatedDenials": denials, "verifiedTls": True,
            "operatorCredentialsUsed": False, "humanControlVerified": False}


def inspect(manifest):
    import environment
    import lifecycle
    import runner
    import site_activation
    lifecycle.gates(manifest)
    lifecycle.context()
    reference = runner.reference()
    reports = {}
    for role in ("edge", "hmi"):
        site_activation.intended_vm(manifest, role)
        name = site_activation.VM_NAMES[role]
        runner.deploy_template("site-command.bicep", f"boundary-{role}-{reference}", {
            "location": manifest["location"], "vmName": name,
            "operation": "verify-boundaries", "runReference": reference,
        }, resource_group=lifecycle.GROUPS[0])
        result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
                              "--vm-name", name, "--name", f"target-verify-boundaries-{reference}",
                              "--expand", "instanceView")
        view = result.get("instanceView") or {}
        if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
            raise RuntimeError(f"Actual {role} boundary verification failed")
        report = json.loads(view.get("output", "null"))
        if (not isinstance(report, dict) or report.get("role") != ("gateway" if role == "edge" else role)
                or report.get("humanControlVerified") is not False):
            raise ValueError("Unexpected boundary verification result")
        if role == "edge":
            if (report.get("relayUid") != 10002 or report.get("actualReadVerified") is not True
                    or report.get("setpointsUnchanged") is not True
                    or report.get("rawPlcAndAdminDenied") is not True
                    or report.get("explicitFunctionDenials") != ["sameValueFc6", "sameValueFc16", "forbiddenFc1", "forbiddenFc4"]):
                raise ValueError("Incomplete deployed relay read-only proof")
        elif (report.get("verifiedTls") is not True or report.get("operatorCredentialsUsed") is not False
              or set(report.get("unauthenticatedDenials", {})) != {"/values", "/setpoint", "/audit"}
              or any(code not in (401, 403) for code in report["unauthenticatedDenials"].values())):
            raise ValueError("Incomplete unauthenticated HMI boundary proof")
        reports[role] = report
        print(json.dumps({"actualBoundaryVerification": {role: report}}), flush=True)
    environment.write_json(Path(".local/boundary-receipt.json"), reports)
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    parser.add_argument("--ensure-idle", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--github-inputs", action="store_true")
    args = parser.parse_args()
    if args.guest:
        print(json.dumps(guest(json.loads(Path("/opt/target/config.json").read_text()), ensure_idle=args.ensure_idle)))
    elif args.manifest:
        import environment
        import lifecycle
        from post_deploy import checked_site
        if args.github_inputs:
            environment.github_inputs("finalize", args.manifest, Path(".local/boundary-context.json"))
        inspect(checked_site(lifecycle.load_manifest(args.manifest)))
    else:
        parser.error("--guest or --manifest is required")
