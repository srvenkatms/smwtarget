"""Observe actual human HMI activity in cloud records; never signs in or writes controls."""
from datetime import datetime, timedelta
import json
import socket
import ssl
import time
from types import SimpleNamespace
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

import lifecycle
import replacement_lifecycle as recovery
import verify_hmi_control
import verify_hmi_login
import verify_ingestion


LATENCY_COLUMNS = ("EventId", "ObservedAt", "CloudIngestedAt")


def latency_records(rows, expected):
    results = {}
    for event_id, observed, ingested in rows:
        if event_id not in expected or event_id in results:
            raise ValueError("Latency rows must match exactly the verified operator events")
        observed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        ingested = datetime.fromisoformat(ingested.replace("Z", "+00:00"))
        if observed.tzinfo is None or ingested.tzinfo is None:
            raise ValueError("Latency requires explicit source and ingestion timestamps")
        results[event_id] = (ingested - observed).total_seconds()
    if set(results) != set(expected):
        raise RuntimeError("Cloud ingestion timestamps are missing for verified operator events")
    return results


class QueryIdentity:
    def __init__(self, azure):
        self.azure = azure

    def get_token(self, scope):
        if scope != verify_ingestion.TOKEN_SCOPE:
            raise ValueError("The demo observer only requests the existing Monitor query audience")
        result = self.azure.invoke(
            "account", "get-access-token", "--resource", "https://api.loganalytics.io")
        if result.get("tenant", "").casefold() != lifecycle.TENANT:
            raise ValueError("Unexpected Monitor token tenant")
        return SimpleNamespace(token=result["accessToken"])


def observe_once(identity, workspace, start, end, report, *, on_diagnostic=None):
    expected = {("plant", "process"), ("hmi", "hmi-health")}
    rows = verify_ingestion.query(
        identity, workspace, verify_ingestion.EVIDENCE_QUERY, on_diagnostic=on_diagnostic)
    if any(not isinstance(row, list) or len(row) != 4 for row in rows):
        raise ValueError("Unexpected collection summary schema")
    summaries = {(row[0], row[1]): row for row in rows}
    if expected <= summaries.keys():
        records = verify_ingestion.require_records(
            rows, {key: timedelta(minutes=5) for key in expected}, end)
        if all(datetime.fromisoformat(item["lastSeen"].replace("Z", "+00:00")) >= start
               for item in records):
            report.update(freshProcessAndHmiCollectionVerified=True, collection=records)
    report["status"] = ("waiting-for-human-login" if report["freshProcessAndHmiCollectionVerified"]
                        else "waiting-for-fresh-cloud-records")
    logins = verify_ingestion.query(
        identity, workspace, verify_hmi_login.query_text(start, end),
        columns=verify_hmi_login.COLUMNS, on_diagnostic=on_diagnostic)
    if logins:
        report.update(humanLoginVerified=True,
                      logins=verify_hmi_login.verified_records(logins, start, end))
    if report["freshProcessAndHmiCollectionVerified"] and report["humanLoginVerified"]:
        report["status"] = "waiting-for-human-dose-change-and-restoration"
        try:
            report["humanDoseDemo"] = verify_hmi_control.check(
                identity, workspace, start, end, on_diagnostic=on_diagnostic)
        except RuntimeError as error:
            if not str(error).startswith((
                    "Requires exactly the human change", "No recent baseline process",
                    "No matching timely simulated", "No observed rising chlorine",
                    "Human control requires both")):
                raise
            report["controlObservationPending"] = str(error)
        else:
            event_ids = [command[stage]["EventId"]
                         for command in report["humanDoseDemo"]["commands"]
                         for stage in ("intent", "completion")]
            text = ('TargetEvidence_CL | where TimeGenerated > ago(1d)'
                    ' and UtilityId == "utility-demo-001" and Simulation == true'
                    ' and SchemaVersion == "1" and Source == "hmi" and Kind == "hmi-audit"'
                    f' | where EventId in ({",".join(json.dumps(value) for value in event_ids)})'
                    ' | extend CloudIngestedAt=ingestion_time()'
                    ' | summarize arg_max(CloudIngestedAt, *) by EventId'
                    ' | project EventId, ObservedAt, CloudIngestedAt | take 5')
            measured = verify_ingestion.query(
                identity, workspace, text, columns=LATENCY_COLUMNS, on_diagnostic=on_diagnostic)
            report["operatorEventIngestionLatencySeconds"] = latency_records(measured, event_ids)
            report.update(humanControlVerified=True, status="human-control-cloud-evidence-verified",
                          verifiedAt=recovery.now().isoformat())


def observation_bounds(plan):
    start = recovery.now()
    stop = min(start + timedelta(minutes=30),
               datetime.fromisoformat(plan["deadline"]) - timedelta(minutes=25))
    if stop <= start:
        raise ValueError("Insufficient bounded observation time remains before mandatory parking")
    return start, stop


def observe_hmi_first(azure, directory, plan):
    if recovery.observation_mode(plan) != "hmi-first":
        raise ValueError("HMI-first observation requires an explicitly admitted full-site plan")
    start, stop = observation_bounds(plan)
    report = {
        "mode": "hmi-first", "startedAt": start.isoformat(), "observeUntil": stop.isoformat(),
        "status": "checking-private-hmi", "hmiHttpsAvailable": False,
        "cloudObservationPerformed": False, "cloudQueryAvailable": False,
        "freshProcessAndHmiCollectionVerified": False,
        "humanLoginVerified": False, "humanControlVerified": False,
        "agentSignedIn": False, "agentControlPosted": False,
        "perceptionVerified": False, "physicalEquipmentAcceptance": False,
    }
    path = directory / "demo-progress.json"
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()),
                          verify_ingestion.NoRedirect())
    while recovery.now() < stop:
        remaining = (stop - recovery.now()).total_seconds()
        if remaining <= 0:
            break
        try:
            with opener.open("https://10.50.2.4/", timeout=min(5, remaining)) as response:
                if response.status != 200:
                    raise RuntimeError("Private HMI did not return HTTP 200")
        except (OSError, RuntimeError, ValueError) as error:
            report.update(status="hmi-observation-failed", hmiHttpsAvailable=False,
                          completedAt=recovery.now().isoformat(),
                          failureType=type(error).__name__)
            recovery.site_power.save(path, report)
            raise
        report.update(status="hmi-ready-cloud-not-evaluated", hmiHttpsAvailable=True,
                      lastObservedAt=recovery.now().isoformat())
        recovery.site_power.save(path, report)
        print(json.dumps(report), flush=True)
        time.sleep(min(20, max(0, (stop - recovery.now()).total_seconds())))
    report.update(status="bounded-hmi-observation-ended", hmiHttpsAvailable=False,
                  completedAt=recovery.now().isoformat())
    recovery.site_power.save(path, report)
    return report


def observe(azure, directory, plan):
    start, stop = observation_bounds(plan)
    workspace = plan["foundation"]["workspaceCustomerId"]
    identity = QueryIdentity(azure)
    report = {
        "startedAt": start.isoformat(), "observeUntil": stop.isoformat(),
        "status": "waiting-for-fresh-cloud-records", "cloudQueryAvailable": False,
        "freshProcessAndHmiCollectionVerified": False,
        "humanLoginVerified": False, "humanControlVerified": False,
        "agentSignedIn": False, "agentControlPosted": False,
        "perceptionVerified": False, "physicalEquipmentAcceptance": False,
    }
    path = directory / "demo-progress.json"

    def diagnostic_receipt(value):
        recovery.record(directory, "monitor-query-" + value["attemptId"], value)

    retry_until = None
    last_dns_error = None
    while recovery.now() < stop:
        try:
            observe_once(identity, workspace, start, recovery.now(), report,
                         on_diagnostic=diagnostic_receipt)
        except socket.gaierror as error:
            last_dns_error = error
            observed = recovery.now()
            if retry_until is None:
                retry_until = min(observed + timedelta(seconds=60), stop)
            failure = {"observedAt": observed.isoformat(), "retryUntil": retry_until.isoformat(),
                       "error": str(error), "errno": error.errno,
                       "privateEndpointVerificationRequired": True}
            report.update(cloudQueryAvailable=False,
                          status=("private-dns-retry-exhausted" if observed >= retry_until
                                  else "waiting-for-private-dns"), lastDnsFailure=failure)
            recovery.site_power.save(path, report)
            recovery.record(directory, "demo-dns-resolution-failure", failure)
            print(json.dumps({"status": report["status"], **failure}), flush=True)
            if observed >= retry_until:
                raise
            time.sleep(min(5, (retry_until - observed).total_seconds()))
            continue
        except (RuntimeError, ValueError, OSError) as error:
            report.update(status="observation-failed", cloudQueryAvailable=False,
                          completedAt=recovery.now().isoformat(),
                          failureType=type(error).__name__)
            recovery.site_power.save(path, report)
            raise
        if retry_until is not None:
            report["dnsRecoveredAt"] = recovery.now().isoformat()
        retry_until = None
        last_dns_error = None
        report["cloudQueryAvailable"] = True
        report["lastObservedAt"] = recovery.now().isoformat()
        recovery.site_power.save(path, report)
        print(json.dumps({key: report[key] for key in (
            "status", "lastObservedAt", "freshProcessAndHmiCollectionVerified",
            "humanLoginVerified", "humanControlVerified")}), flush=True)
        if report["humanControlVerified"]:
            return report
        time.sleep(20)
    if last_dns_error is not None:
        report.update(status="private-dns-retry-exhausted", completedAt=recovery.now().isoformat())
        recovery.site_power.save(path, report)
        raise last_dns_error
    report.update(status="bounded-observation-ended", completedAt=recovery.now().isoformat())
    recovery.site_power.save(path, report)
    return report
