"""Verify actual recent cloud records over private TLS, never infer them from an outbox."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import re
import socket
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
import uuid

import azure_credentials
import lifecycle
import verify

API = "https://api.loganalytics.azure.com"
# The query hostname is not the registered Entra resource audience.
TOKEN_SCOPE = "https://api.loganalytics.io/.default"
EVIDENCE_QUERY = """
TargetEvidence_CL
| where TimeGenerated > ago(15m) and ObservedAt > ago(5m) and ObservedAt < now() + 1m
| where UtilityId == "utility-demo-001" and Simulation == true and SchemaVersion == "1"
| where (Source == "plant" and Kind == "process") or (Source == "hmi" and Kind == "hmi-health")
| summarize Records=count(), LastSeen=max(ObservedAt) by Source, Kind
"""
HOST_QUERY = """
union
(Heartbeat | where TimeGenerated > ago(15m)
 | project TimeGenerated, _ResourceId, Kind="heartbeat"),
(Syslog | where TimeGenerated > ago(1d)
 | project TimeGenerated, _ResourceId, Kind="syslog"),
(Event | where TimeGenerated > ago(1d)
 | project TimeGenerated, _ResourceId, Kind="windows-event")
| where _ResourceId in~ (OWNED_VM_IDS)
| extend Source=tolower(tostring(split(_ResourceId, "/")[-1]))
| summarize Records=count(), LastSeen=max(TimeGenerated) by Source, Kind
""".replace("OWNED_VM_IDS", ", ".join(json.dumps(
    f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[0]}"
    f"/providers/Microsoft.Compute/virtualMachines/vm-tgt-{role}")
    for role in ("plant", "hmi", "gateway", "operator")))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class QueryDiagnosticError(RuntimeError):
    pass


def request_identifiers(headers):
    identifiers = {}
    if headers is not None:
        for name in ("x-ms-request-id", "x-ms-correlation-request-id"):
            value = headers.get(name)
            if isinstance(value, str) and re.fullmatch(
                    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value, re.IGNORECASE):
                identifiers[name] = value.lower()
    return identifiers


def query(identity, workspace, text, *, columns=("Source", "Kind", "Records", "LastSeen"),
          on_diagnostic=None):
    started = phase_started = time.monotonic()
    phase = "request-setup"
    completed = False
    failure = None
    headers = None
    try:
        endpoint = API + f"/v1/workspaces/{uuid.UUID(workspace)}/query"
        phase, phase_started = "private-validation", time.monotonic()
        verify.private_endpoint(API)
        phase, phase_started = "token-acquisition", time.monotonic()
        token = identity.get_token(TOKEN_SCOPE).token
        phase, phase_started = "request-setup", time.monotonic()
        request = Request(endpoint, data=json.dumps({"query": text, "timespan": "P1D"}).encode(),
                          headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        opener = build_opener(ProxyHandler({}), HTTPSHandler(), NoRedirect())
        phase, phase_started = "open-headers", time.monotonic()
        try:
            with opener.open(request, timeout=60) as response:
                headers = getattr(response, "headers", None)
                phase, phase_started = "body-read", time.monotonic()
                payload = json.load(response)
        except HTTPError as error:
            failure, headers = error, error.headers
            raise RuntimeError(f"Private cloud-record query failed: HTTP {error.code}; no permissions changed") from None
        except URLError as error:
            failure = error
            reason = error.reason
            if isinstance(reason, socket.gaierror):
                raise reason from None
            details = type(reason).__name__
            if isinstance(reason, OSError) and isinstance(reason.errno, int):
                details += f", errno {reason.errno}"
            raise RuntimeError(
                f"Private cloud-record query transport failed ({details}); no public fallback") from None
        phase, phase_started = "result-validation", time.monotonic()
        if not isinstance(payload, dict) or payload.get("error"):
            raise RuntimeError("Cloud-record query returned an error or partial result")
        tables = [table for table in payload.get("tables", []) if table.get("name") == "PrimaryResult"]
        if (len(tables) != 1
                or [column["name"] for column in tables[0]["columns"]] != list(columns)):
            raise ValueError("Cloud-record query returned an unexpected result schema")
        rows = tables[0]["rows"]
        completed = True
        return rows
    finally:
        if on_diagnostic is not None:
            failure = None if completed else failure or sys.exc_info()[1]
            outcome = "succeeded" if completed else type(failure).__name__
            try:
                finished = time.monotonic()
                diagnostic = {
                    "attemptId": str(uuid.uuid4()),
                    "observedAt": datetime.now(timezone.utc).isoformat(),
                    "phase": phase, "status": "succeeded" if completed else "failed",
                    "elapsedSeconds": round(finished - started, 6),
                    "phaseElapsedSeconds": round(finished - phase_started, 6),
                }
                if failure is not None:
                    diagnostic["exceptionType"] = type(failure).__name__
                    reason = failure.reason if isinstance(failure, URLError) else failure
                    if reason is not failure:
                        diagnostic["reasonType"] = type(reason).__name__
                    if isinstance(reason, OSError) and type(reason.errno) is int:
                        diagnostic["errno"] = reason.errno
                    if isinstance(failure, HTTPError):
                        diagnostic["httpStatus"] = failure.code
                identifiers = request_identifiers(headers)
                if identifiers:
                    diagnostic["requestIds"] = identifiers
                on_diagnostic(diagnostic)
            except (OSError, ValueError, TypeError, RuntimeError) as error:
                raise QueryDiagnosticError(
                    f"Private query diagnostic persistence failed ({type(error).__name__}); "
                    f"query outcome: {outcome}") from None


def require_records(rows, expected, now):
    seen = set()
    report = []
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("Invalid cloud evidence summary")
        source, kind, count, last = row
        if (not isinstance(source, str) or not isinstance(kind, str) or type(count) is not int
                or count < 1 or not isinstance(last, str)):
            raise ValueError("Invalid cloud evidence source/count")
        observed = datetime.fromisoformat(last.replace("Z", "+00:00"))
        window = expected.get((source, kind))
        if window is None:
            continue
        if observed.tzinfo is None or not now - window <= observed <= now + timedelta(minutes=1):
            raise RuntimeError(f"Cloud evidence is stale or future-dated: {source}/{kind}")
        if (source, kind) in seen:
            raise ValueError("Duplicate cloud evidence summary")
        seen.add((source, kind))
        report.append({"source": source, "kind": kind, "records": count, "lastSeen": last})
    missing = set(expected) - seen
    if missing:
        raise RuntimeError("Actual cloud evidence missing: " + ", ".join(f"{source}/{kind}" for source, kind in sorted(missing)))
    return report


def check(manifest):
    lifecycle.gates(manifest)
    lifecycle.context()
    foundation = lifecycle.outputs()["foundation"]
    for group in lifecycle.GROUPS:
        lifecycle.assert_owned(lifecycle.az("group", "show", "--name", group))
    expected = {("plant", "process"): timedelta(minutes=5), ("hmi", "hmi-health"): timedelta(minutes=5)}
    hosts = ("vm-tgt-plant", "vm-tgt-hmi", "vm-tgt-gateway", "vm-tgt-operator")
    native = {(host, "heartbeat"): timedelta(minutes=15) for host in hosts}
    native.update({(host, "syslog"): timedelta(days=1) for host in hosts[:3]})
    native[("vm-tgt-operator", "windows-event")] = timedelta(days=1)
    with azure_credentials.credential() as identity:
        evidence = require_records(query(identity, foundation["workspaceCustomerId"], EVIDENCE_QUERY),
                                   expected, datetime.now(timezone.utc))
        host_logs = require_records(query(identity, foundation["workspaceCustomerId"], HOST_QUERY),
                                    native, datetime.now(timezone.utc))
    report = {"actualPrivateCloudRecords": evidence, "actualNativeHostRecords": host_logs,
              "operatorAuditAcceptance": "Requires an actual human HMI action and its matching cloud record"}
    print(json.dumps(report), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()
    check(lifecycle.load_manifest(args.manifest))


if __name__ == "__main__":
    main()
