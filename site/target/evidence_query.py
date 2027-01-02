"""Fixed cloud query families with private-address-pinned TLS and no redirects."""
from datetime import datetime, timedelta, timezone
import http.client
import ipaddress
import json
import logging
import socket
import ssl
import uuid

from .evidence import COLUMNS, UTILITY, VM_IDS, normalize, response, utc
from . import security_evidence
from .utility_scope import UTILITY_SYNC, admitted_utility, synthetic_event_id

HOST = "api.loganalytics.azure.com"
SCOPE = "https://api.loganalytics.io/.default"
LOG = logging.getLogger(__name__)
HISTORICAL_KINDS = {
    "process": {"process"}, "audit": {"hmi-audit"}, "health": {"hmi-health", "collection-error"},
    "windows": {"windows-event"}, "linux": {"syslog"},
    "firewall": {"firewall-diagnostic"}, "vpn": {"vpn-diagnostic"},
}


class SourceUnavailable(RuntimeError):
    def __init__(self, message, *, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def checked_historical_window(source, utility, workspace, family, start, end, retrieved_at):
    """Revalidate citations at a consumer boundary, including injected source adapters."""
    first, last, as_of = utc(start), utc(end), utc(retrieved_at)
    admitted_utility(utility)
    if (family not in HISTORICAL_KINDS
            or utility == UTILITY_SYNC and family not in ("process", "health")
            or not as_of - timedelta(days=30) <= first < last <= as_of
            or last - first > timedelta(minutes=70)
            or source["utilityId"] != utility or source["workspaceId"] != workspace
            or source["family"] != family or source["windowStart"] != start
            or source["windowEnd"] != end or source["retrievedAt"] != retrieved_at
            or type(source["truncated"]) is not bool
            or not isinstance(source["records"], list) or len(source["records"]) > 250):
        raise SourceUnavailable("Historical evidence envelope differs from the admitted request")
    checked, seen = [], set()
    custom = {"process": "plant", "hmi-audit": "hmi", "hmi-health": "hmi", "collection-error": "edge"}
    for record in source["records"]:
        kind = record["kind"]
        if (kind not in HISTORICAL_KINDS[family]
                or not first <= utc(record["observedAt"]) <= last
                or not utc(record["observedAt"]) <= utc(record["ingestedAt"]) <= as_of):
            raise SourceUnavailable("Historical evidence family/window differs")
        if family in ("process", "audit", "health"):
            if not isinstance(record["eventId"], str) or str(uuid.UUID(record["eventId"])) != record["eventId"]:
                raise SourceUnavailable("Canonical custom evidence reference required")
            name, resource = custom[kind], ""
            normalizer = lambda row, scope, now: normalize(row, scope, now, utility=utility)
        else:
            resource = record["sourceAssetId"]
            resources = VM_IDS if family in ("windows", "linux") else security_evidence.RESOURCES
            name = next((name for name, value in resources.items()
                         if isinstance(resource, str) and value.casefold() == resource.casefold()), "unowned")
            normalizer = lambda row, scope, now: security_evidence.normalize(row, scope, now, family)
        rebuilt = normalizer([
            record["eventId"], record["observedAt"], record["ingestedAt"], name, kind,
            json.dumps(record["payload"], allow_nan=False), resource,
        ], workspace, as_of)
        if record != rebuilt:
            raise SourceUnavailable("Historical evidence content or provenance differs from its source contract")
        key = tuple(rebuilt["provenance"][key] for key in ("workspaceId", "table", "recordId"))
        if key in seen:
            raise SourceUnavailable("Duplicate historical evidence reference")
        seen.add(key)
        checked.append(rebuilt)
    return sorted(checked, key=lambda record: (utc(record["observedAt"]), record["eventId"]))


class PrivateConnection(http.client.HTTPSConnection):
    def connect(self):
        addresses = {item[4][0] for item in socket.getaddrinfo(self.host, 443, type=socket.SOCK_STREAM)}
        network = ipaddress.ip_network("10.60.2.0/24")
        if not addresses or not all(ipaddress.ip_address(value) in network for value in addresses):
            raise SourceUnavailable("Cloud DNS is not exclusively in the managed private endpoint subnet")
        raw = socket.create_connection((sorted(addresses)[0], 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except (OSError, ssl.SSLError):
            raw.close()
            raise


def query_text(family, minutes, *, utility=UTILITY):
    admitted_utility(utility)
    if type(minutes) is not int or not 1 <= minutes <= 60:
        raise ValueError("Query window outside bounds")
    if family == "hmi":
        family = "audit"
    if utility == UTILITY_SYNC and family not in ("process", "health"):
        raise SourceUnavailable("Utility-Sync has no admitted native host, audit or network feed")
    if family in ("windows", "linux", *security_evidence.CATEGORIES):
        return security_evidence.query_text(family, minutes)
    if family in ("process", "audit", "health"):
        selection = {
            "process": '(Source == "plant" and Kind == "process")',
            "audit": '(Source == "hmi" and Kind == "hmi-audit")',
            "health": '((Source == "hmi" and Kind == "hmi-health") or (Source == "edge" and Kind == "collection-error"))',
        }[family]
        return f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and ObservedAt between (ago({minutes}m) .. now())
| where UtilityId == "{utility}" and SchemaVersion == "1" and Simulation == true
| where {selection}
| extend IngestedAt=ingestion_time()
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
"""
    if family != "hosts":
        raise ValueError("Unsupported query family")
    ids = ",".join(json.dumps(value) for value in VM_IDS.values())
    sources = ",".join(
        f"_ResourceId =~ {json.dumps(identifier)},{json.dumps(role)}"
        for role, identifier in VM_IDS.items())
    return f"""
union
(Heartbeat | project ObservedAt=TimeGenerated, IngestedAt=ingestion_time(), _ResourceId,
 Kind="heartbeat", Payload=tostring(pack("computer", Computer, "category", Category))),
(Syslog | project ObservedAt=TimeGenerated, IngestedAt=ingestion_time(), _ResourceId,
 Kind="syslog", Payload=tostring(pack("computer", Computer, "severity", SeverityLevel, "message", SyslogMessage))),
(Event | project ObservedAt=TimeGenerated, IngestedAt=ingestion_time(), _ResourceId,
 Kind="windows-event", Payload=tostring(pack("computer", Computer, "eventId", EventID, "log", EventLog, "message", RenderedDescription)))
| where ObservedAt between (ago({minutes}m) .. now()) and _ResourceId in~ ({ids})
| extend Source=case({sources},"unowned"),
 EventId=hash_sha256(strcat(_ResourceId, "|", ObservedAt, "|", Kind, "|", Payload))
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=_ResourceId
"""


class MonitorEvidence:
    def __init__(self, workspace, credential, *, utility=UTILITY):
        self.utility = admitted_utility(utility)
        self.workspace = str(uuid.UUID(workspace))
        self.credential = credential

    def query(self, family, minutes):
        return self._query(query_text(family, minutes, utility=self.utility))

    def process_window(self, utility, start, end):
        """Initial-utility process history only, with an absolute evaluation window."""
        first, last = utc(start), utc(end)
        if (utility != self.utility or not 0 < (last - first).total_seconds() <= 3600):
            raise ValueError("Only the admitted utility and a bounded process window may be queried")
        # Parse/re-encode timestamps rather than interpolate caller-supplied KQL.
        statement = f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and ObservedAt between (datetime({first.isoformat()}) .. datetime({last.isoformat()}))
| where UtilityId == "{self.utility}" and SchemaVersion == "1" and Simulation == true
| where Source == "plant" and Kind == "process"
| extend IngestedAt=ingestion_time()
| where IngestedAt <= datetime({last.isoformat()})
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
"""
        rows = self._query(statement)
        records = [normalize(row, self.workspace, last, utility=self.utility) for row in rows]
        if any(record["kind"] != "process" or not first <= utc(record["observedAt"]) <= last
               or not utc(record["observedAt"]) <= utc(record["ingestedAt"]) <= last for record in records):
            raise SourceUnavailable("Process evidence differs from the admitted family/window")
        return {"utilityId": utility, "workspaceId": self.workspace, "windowStart": start,
                "windowEnd": end, "records": records, "truncated": len(rows) == 250}

    def historical_window(self, utility, family, start, end, retrieved_at):
        """Historical observation time is independent of the ingestion retrieval cutoff."""
        first, last, as_of = utc(start), utc(end), utc(retrieved_at)
        selections = {
            "process": 'Source == "plant" and Kind == "process"',
            "audit": 'Source == "hmi" and Kind == "hmi-audit"',
            "health": '((Source == "hmi" and Kind == "hmi-health") or (Source == "edge" and Kind == "collection-error"))',
        }
        security_family = family in ("windows", "linux", "firewall", "vpn")
        if (utility != self.utility or not (family in selections or security_family)
                or not as_of - timedelta(days=30) <= first < last <= as_of
                or last - first > timedelta(minutes=70)):
            raise ValueError("Historical evidence requires a bounded absolute UTC window within 30 days")
        if utility == UTILITY_SYNC and family not in ("process", "health"):
            raise SourceUnavailable("Utility-Sync has no admitted native host, audit or network feed")
        if security_family:
            statement = security_evidence.query_text(
                family, start=start, end=end, retrieved_at=retrieved_at)
        else:
            statement = f"""
TargetEvidence_CL
| where ObservedAt between (datetime({first.isoformat()}) .. datetime({last.isoformat()}))
| where UtilityId == "{self.utility}" and SchemaVersion == "1" and Simulation == true
| where {selections[family]}
| extend IngestedAt=ingestion_time()
| where IngestedAt <= datetime({as_of.isoformat()})
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
"""
        rows = self._query(statement, timespan="P30D")
        records = ([security_evidence.normalize(row, self.workspace, as_of, family) for row in rows]
                   if security_family else [normalize(row, self.workspace, as_of, utility=self.utility) for row in rows])
        kinds = {"process": {"process"}, "audit": {"hmi-audit"},
                 "health": {"hmi-health", "collection-error"},
                 "windows": {"windows-event"}, "linux": {"syslog"},
                 "firewall": {"firewall-diagnostic"}, "vpn": {"vpn-diagnostic"}}[family]
        if any(record["kind"] not in kinds or not first <= utc(record["observedAt"]) <= last
               or not utc(record["observedAt"]) <= utc(record["ingestedAt"]) <= as_of for record in records):
            raise SourceUnavailable("Historical evidence family/window differs")
        return {"utilityId": utility, "workspaceId": self.workspace, "family": family,
                "windowStart": start, "windowEnd": end, "retrievedAt": retrieved_at,
                "records": records, "truncated": len(rows) == 250}

    def _query(self, statement, *, timespan="P1D", columns=COLUMNS, max_rows=250):
        connection = PrivateConnection(HOST, timeout=20, context=ssl.create_default_context())
        try:
            # Validate and pin private DNS/TLS before obtaining or sending a token.
            connection.connect()
            token = self.credential.get_token(SCOPE).token
            connection.request("POST", f"/v1/workspaces/{self.workspace}/query",
                               body=json.dumps({"query": statement, "timespan": timespan}),
                               headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            result = connection.getresponse()
            if result.status != 200:
                raise SourceUnavailable(f"Monitor query failed with HTTP {result.status}", status_code=result.status)
            raw = result.read(2_000_001)
            if len(raw) > 2_000_000:
                raise SourceUnavailable("Monitor response exceeds bounded size")
            body = json.loads(raw)
        except (OSError, http.client.HTTPException) as error:
            raise SourceUnavailable("Private Monitor transport failed; no public fallback") from error
        finally:
            connection.close()
        if not isinstance(body, dict) or body.get("error"):
            raise SourceUnavailable("Monitor returned an error or partial result")
        tables = body.get("tables")
        if (not isinstance(tables, list) or len(tables) != 1
                or not isinstance(tables[0], dict)
                or tables[0].get("name") != "PrimaryResult"
                or not isinstance(tables[0].get("columns"), list)
                or not all(isinstance(column, dict) for column in tables[0]["columns"])
                or [c.get("name") for c in tables[0].get("columns", [])] != list(columns)
                or not isinstance(tables[0].get("rows"), list)
                or len(tables[0]["rows"]) > max_rows):
            raise SourceUnavailable("Monitor result violates the bounded evidence schema")
        return tables[0]["rows"]

    def snapshot(self, minutes):
        now, records, failures = datetime.now(timezone.utc), [], set()
        for family in (("process", "health") if self.utility == UTILITY_SYNC else ("process", "audit", "health", "hosts")):
            try:
                rows = self.query(family, minutes)
                now = datetime.now(timezone.utc)
                normalized = [normalize(row, self.workspace, now, utility=self.utility) for row in rows]
                allowed = {"process": {"process"}, "audit": {"hmi-audit"},
                           "health": {"hmi-health", "collection-error"},
                           "hosts": {"heartbeat", "syslog", "windows-event"}}[family]
                if any(record["kind"] not in allowed for record in normalized):
                    raise ValueError("Query returned a record outside its source family")
                records.extend(normalized)
            except (SourceUnavailable, ValueError, TypeError, KeyError):
                LOG.exception("Evidence source failed validation/query: %s", family)
                failures.add(family)
        return response(records, self.workspace, minutes, now, failures, utility=self.utility)

    def synthetic_snapshot(self, run_id, minutes):
        """A labelled utility batch in the existing evidence contract; no receipt or model substitution."""
        if (not isinstance(run_id, str) or str(uuid.UUID(run_id)) != run_id
                or type(minutes) is not int or not 1 <= minutes <= 60):
            raise ValueError("One canonical synthetic run and bounded evidence window required")
        identifiers = {synthetic_event_id(self.utility, run_id, source, index)
                       for source in ("plant", "hmi") for index in range(3)}
        selected_ids = ",".join(json.dumps(value) for value in sorted(identifiers))
        rows = self._query(f"""
TargetEvidence_CL
| where TimeGenerated > ago(1d) and ObservedAt between (ago({minutes}m) .. now())
| where UtilityId == "{self.utility}" and SchemaVersion == "1" and Simulation == true
| where (Source == "plant" and Kind == "process") or (Source == "hmi" and Kind == "hmi-health")
| where tostring(todynamic(Payload).SyntheticRunId) == "{run_id}"
| where EventId in ({selected_ids})
| extend IngestedAt=ingestion_time()
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId=""
""")
        now = datetime.now(timezone.utc)
        records = [normalize(row, self.workspace, now, utility=self.utility) for row in rows]
        if any(record["payload"].get("SyntheticRunId") != run_id
               or record["eventId"] not in identifiers
               or record["kind"] not in ("process", "hmi-health")
               or not now - timedelta(minutes=minutes) <= utc(record["observedAt"]) <= now
               for record in records):
            raise SourceUnavailable("Evidence differs from the selected synthetic utility run")
        body = response(records, self.workspace, minutes, now, set(), utility=self.utility)
        body.update(syntheticRunId=run_id, synthetic=True, limitReached=len(rows) == 250)
        body["health"] = [item for item in body["health"] if item["kind"] != "heartbeat"]
        body["coverage"] = [{
            "source": "Selected synthetic utility run",
            "status": "records-returned" if records else "no-records-in-window",
            "note": "Only labelled process/health records for this run; not complete plant or security coverage."}]
        return body

    def security_snapshot(self, minutes):
        if self.utility != UTILITY:
            raise SourceUnavailable("Native security feeds are not admitted for Utility-Sync")
        records, failures = [], set()
        for family in security_evidence.FAMILIES:
            try:
                rows = self.query(family, minutes)
                now = datetime.now(timezone.utc)
                normalized = [security_evidence.normalize(row, self.workspace, now, family) for row in rows]
                records.extend(normalized)
            except (SourceUnavailable, ValueError, TypeError, KeyError):
                LOG.exception("Security evidence source unavailable or invalid: %s", family)
                failures.add(family)
        return security_evidence.response(
            records, self.workspace, minutes, datetime.now(timezone.utc), failures)
