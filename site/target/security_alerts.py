"""Read-only alert inventory from reviewed Sentinel associations and owned Defender resources."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import logging

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid
from .evidence import UTILITY, utc
from .evidence_query import SourceUnavailable
from .utility_config import text

LOG = logging.getLogger(__name__)
FAMILIES = ("sentinel", "defender")
HOURS = (24, 168, 720)
LIMIT = 250
ALERT_COLUMNS = ("SystemAlertId", "ProductName", "VendorName", "ProviderName", "TimeGenerated",
                 "IncidentName", "RelatedAnalyticRuleIds")


class SecurityAlerts:
    def __init__(self, native, evidence, *, clock=None):
        self.native, self.evidence = native, evidence
        if native is not None and (native.utility != UTILITY or evidence.utility != UTILITY
                                   or native.workspace != evidence.workspace):
            raise ValueError("Alert readers must share the existing utility/workspace binding")
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def sentinel_query(self, start, end):
        rules = sorted(self.native.rules | {rule.rsplit("/", 1)[-1] for rule in self.native.rules})
        scan = (utc(end) - timedelta(days=30)).isoformat()
        return f"""
let admitted = SecurityIncident
| where TimeGenerated between (datetime({scan}) .. datetime({end}))
| summarize arg_max(TimeGenerated, *) by IncidentName
| extend Rules=parse_json(tolower(tostring(RelatedAnalyticRuleIds)))
| where array_length(Rules) > 0
| where array_length(set_difference(Rules, dynamic({json.dumps(rules)}))) == 0
| mv-expand AlertIds
| project SystemAlertId=tostring(AlertIds), IncidentName, RelatedAnalyticRuleIds=Rules
| where isnotempty(SystemAlertId);
SecurityAlert
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| join kind=inner admitted on SystemAlertId
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| top {LIMIT + 1} by TimeGenerated desc
| project SystemAlertId, ProductName, VendorName, ProviderName, TimeGenerated, IncidentName, RelatedAnalyticRuleIds
"""

    def _sentinel(self, start, end):
        rows = self.evidence._query(self.sentinel_query(start, end), timespan="P30D",
                                    columns=ALERT_COLUMNS, max_rows=LIMIT + 1)
        if len(rows) > LIMIT + 1:
            raise SourceUnavailable("Alert query exceeded its row bound")
        records = []
        allowed = self.native.rules | {rule.rsplit("/", 1)[-1] for rule in self.native.rules}
        for row in rows[:LIMIT]:
            if not isinstance(row, list) or len(row) != 7:
                raise ValueError("Unexpected Sentinel alert projection")
            identity, product, vendor, provider, observed, incident, raw_rules = row
            canonical_guid(incident)
            rules = json.loads(raw_rules) if isinstance(raw_rules, str) else raw_rules
            if (not isinstance(rules, list) or not rules or len(rules) > 16
                    or any(not isinstance(rule, str) or rule.casefold() not in allowed for rule in rules)):
                raise ValueError("Alert lacks an exact reviewed incident/rule association")
            text(provider, 512)
            records.append(self._record(identity, product, vendor, observed, start, end, {
                "service": "AzureMonitor", "workspaceId": self.native.workspace,
                "table": "SecurityAlert", "recordId": identity,
                "incidentResourceId": self.native.sentinel + "/incidents/" + incident,
                "relatedAnalyticRuleIds": rules, "providerName": provider,
            }))
        return records, len(rows) > LIMIT, len(rows), 0

    @staticmethod
    def _record(identity, product, vendor, observed, start, end, provenance):
        for value in (identity, product, vendor):
            text(value, 512)
        if not utc(start) <= utc(observed) <= utc(end):
            raise ValueError("Alert timestamp lies outside the requested window")
        return {"id": identity, "product": product, "vendor": vendor,
                "observedAt": observed, "provenance": provenance}

    def _defender(self, start, end):
        resources, truncated = self.native._page("defender", start, end)
        if not isinstance(resources, list) or len(resources) > LIMIT or type(truncated) is not bool:
            raise SourceUnavailable("Defender alert page exceeds its existing bounded contract")
        records, excluded = [], 0
        for resource in resources:
            record = self.native.normalize(resource, "defender", utc(end))
            if record is None or not utc(start) <= utc(record["observedAt"]) <= utc(end):
                excluded += 1
                continue
            properties = record["payload"]["properties"]
            records.append(self._record(properties["systemAlertId"], properties["productName"],
                                        properties["vendorName"], record["observedAt"], start, end,
                                        record["provenance"]))
        return records, truncated, len(resources), excluded

    def _source(self, family, start, end):
        source = {"source": family, "count": None, "observedCount": None, "truncated": False,
                  "scannedRecords": None, "excludedRecords": None, "duplicatesRemoved": 0,
                  "timeBasis": "alert-record-TimeGenerated" if family == "sentinel" else "alert-timeGeneratedUtc",
                  "provenance": {"service": "AzureMonitor" if family == "sentinel" else "MicrosoftDefenderForCloud",
                                 "collection": "SecurityAlert joined to SecurityIncident" if family == "sentinel"
                                 else "Microsoft.Security/alerts"}}
        if self.native is None:
            return [], {**source, "status": "not-configured", "reason": "Existing native security binding is absent."}
        source["provenance"]["scope"] = self.native.workspace_resource if family == "sentinel" else self.native.site
        try:
            records, truncated, scanned, excluded = (
                self._sentinel(start, end) if family == "sentinel" else self._defender(start, end))
            unique = {}
            for record in records:
                key = (record["vendor"], record["product"], record["id"])
                if key in unique and utc(unique[key]["observedAt"]) != utc(record["observedAt"]):
                    raise ValueError("Duplicate alert identities contradict their source timestamp")
                unique[key] = record
            count = len(unique)
            return list(unique.values()), {**source, "status": "truncated" if truncated else
                                           "records-returned" if count else "no-alerts-in-query",
                                           "count": None if truncated else count, "observedCount": count,
                                           "truncated": truncated, "scannedRecords": scanned,
                                           "excludedRecords": excluded, "duplicatesRemoved": len(records) - count}
        except (SourceUnavailable, AzureError, ValueError, TypeError, KeyError) as error:
            LOG.warning("Security alert source %s unavailable (%s)", family, type(error).__name__, exc_info=True)
            denied = isinstance(error, SourceUnavailable) and error.status_code in (401, 403)
            return [], {**source, "status": "unauthorized" if denied else "unavailable",
                        "reason": "Existing source authorization denied." if denied else "Source read or validation failed."}

    def read(self, utility, hours):
        if utility != UTILITY or type(hours) is not int or hours not in HOURS:
            raise ValueError("One admitted utility and 24/168/720-hour alert window required")
        now = self.clock()
        if not isinstance(now, datetime) or now.utcoffset() != timedelta(0):
            raise ValueError("Explicit UTC alert retrieval clock required")
        start, end = (now - timedelta(hours=hours)).isoformat(), now.isoformat()
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda family: self._source(family, start, end), FAMILIES))
        sources = [coverage for _, coverage in results]
        identities = {(record["vendor"], record["product"], record["id"])
                      for records, _ in results for record in records}
        complete = all(source["count"] is not None for source in sources)
        return {
            "schemaVersion": "1", "utilityId": utility, "windowHours": hours,
            "windowStart": start, "windowEnd": end, "generatedAt": end,
            "status": "queried" if complete else "partial", "sources": sources,
            "total": len(identities) if complete else None,
            "observedTotal": len(identities),
            "crossSourceDuplicatesRemoved": sum(len(records) for records, _ in results) - len(identities),
            "coverage": {
                "status": "bounded-source-inventory", "perSourceLimit": LIMIT,
                "limitations": [
                    "Sentinel counts SecurityAlert records linked by exact AlertIds to latest retained SecurityIncident records with only admitted analytic rules.",
                    "Sentinel alert TimeGenerated is the recorded timestamp; incident association scan covers 30 days. Unassociated alerts and deleted/older incident exports are not covered.",
                    "Defender for Cloud counts only native alerts associated with existing owned resources; its first 250 current resources may truncate the requested interval.",
                    "Window timestamps are inclusive. These are distinct alert identities, not incidents, raw host logs, evaluations or healthy-feed verdicts.",
                    "Exact vendor/product/systemAlertId matches deduplicate across sources; differing identifiers are not assumed equivalent. Per-source counts are not additive.",
                ],
            },
        }
