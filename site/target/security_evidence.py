"""Five owned security feeds; observations are not attack or impact findings."""
import json
import re
from datetime import timedelta

from .evidence import COLUMNS, SCOPE, SUBSCRIPTION, UTILITY, VM_IDS, invalid_constant, normalize as normalize_evidence, utc

PREFIX = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/"
RESOURCES = {
    "firewall": PREFIX + SCOPE["resourceGroups"][0] + "/providers/Microsoft.Network/azureFirewalls/fw-site",
    "vpn-site": PREFIX + SCOPE["resourceGroups"][0] + "/providers/Microsoft.Network/virtualNetworkGateways/vpn-site",
    "vpn-cloud": PREFIX + SCOPE["resourceGroups"][2] + "/providers/Microsoft.Network/virtualNetworkGateways/vpn-cloud",
}
CATEGORIES = {
    "firewall": ("AzureFirewallNetworkRule", "AzureFirewallApplicationRule", "AzureFirewallDnsProxy",
                 "AZFWNetworkRule", "AZFWApplicationRule", "AZFWDnsQuery"),
    "vpn": ("GatewayDiagnosticLog", "TunnelDiagnosticLog", "RouteDiagnosticLog",
            "IKEDiagnosticLog", "P2SDiagnosticLog"),
}
KINDS = {"firewall": "firewall-diagnostic", "vpn": "vpn-diagnostic"}
FAMILIES = ("windows", "linux", "firewall", "vpn", "hmi")
WINDOWS_EVENTS = (4624, 4625, 4634, 4672, 4688, 1102)


def query_text(family, minutes=None, *, start=None, end=None, retrieved_at=None):
    if family not in FAMILIES:
        raise ValueError("Unsupported bounded security query")
    if start is None and end is None and retrieved_at is None:
        if type(minutes) is not int or not 1 <= minutes <= 60:
            raise ValueError("Unsupported bounded security query")
        window = f"TimeGenerated between (ago({minutes}m) .. now())"
        cutoff = ""
    else:
        first, last, as_of = utc(start), utc(end), utc(retrieved_at)
        if (minutes is not None or not as_of - timedelta(days=30) <= first < last <= as_of
                or last - first > timedelta(minutes=70)):
            raise ValueError("Historical security requires a bounded absolute UTC window within 30 days")
        window = f"TimeGenerated between (datetime({first.isoformat()}) .. datetime({last.isoformat()}))"
        cutoff = f"| where IngestedAt <= datetime({as_of.isoformat()})"
    if family in ("windows", "linux"):
        resources = {name: identifier for name, identifier in VM_IDS.items()
                     if (name == "operator") == (family == "windows")}
        identifiers = ",".join(json.dumps(value) for value in resources.values())
        sources = ",".join(f"_ResourceId =~ {json.dumps(value)},{json.dumps(name)}"
                           for name, value in resources.items())
        selection = (
            'Event\n| where EventLog == "Security" and EventID in ('
            + ",".join(str(value) for value in WINDOWS_EVENTS) + ')\n'
            '| extend Kind="windows-event", Payload=tostring(pack("computer", Computer, "eventId", EventID, '
            '"log", EventLog, "message", substring(RenderedDescription, 0, 4096))), '
            'IdentityFields=tostring(pack_array(Computer, EventID, EventLog, RenderedDescription, '
            'tostring(column_ifexists("EventOriginId", ""))))'
            if family == "windows" else
            'Syslog\n| where Facility in~ ("auth", "authpriv") '
            'or SeverityLevel in~ ("emerg", "alert", "crit", "err", "error", "warning") '
            'or (ProcessName =~ "systemd" and (SyslogMessage contains "target-" or SyslogMessage contains "openplc"))\n'
            '| extend Kind="syslog", Payload=tostring(pack("computer", Computer, "severity", SeverityLevel, '
            '"facility", Facility, "process", ProcessName, "message", substring(SyslogMessage, 0, 4096))), '
            'IdentityFields=tostring(pack_array(Computer, SeverityLevel, Facility, ProcessName, SyslogMessage))'
        )
        return f"""
{selection}
| where {window} and _ResourceId in~ ({identifiers})
| extend IngestedAt=ingestion_time(), Source=case({sources},"unowned"),
 EventId=hash_sha256(tostring(pack_array(_ResourceId, TimeGenerated, Kind, IdentityFields)))
{cutoff}
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by TimeGenerated desc
| project EventId, ObservedAt=TimeGenerated, IngestedAt, Source, Kind, Payload, ResourceId=_ResourceId
"""
    if family == "hmi":
        raise ValueError("HMI security uses the existing audited evidence query")
    resources = {name: identifier for name, identifier in RESOURCES.items()
                 if (name == "firewall") == (family == "firewall")}
    identifiers = ",".join(json.dumps(value) for value in resources.values())
    sources = ",".join(f"_ResourceId =~ {json.dumps(value)},{json.dumps(name)}"
                       for name, value in resources.items())
    categories = ",".join(json.dumps(value) for value in CATEGORIES[family])
    return f"""
AzureDiagnostics
| where {window}
| where _ResourceId in~ ({identifiers}) and Category in ({categories})
| project ObservedAt=TimeGenerated, IngestedAt=ingestion_time(),
 Source=case({sources},"unowned"), Kind="{KINDS[family]}", ResourceId=_ResourceId,
 DiagnosticCategory=tostring(Category), DiagnosticOperation=tostring(column_ifexists("OperationName", "")),
 DiagnosticMessage=substring(coalesce(tostring(column_ifexists("msg_s", "")),
 tostring(column_ifexists("Message", "")), tostring(column_ifexists("message_s", "")),
 strcat("Structured diagnostic fields: protocol=", tostring(column_ifexists("Protocol_s", "")),
 "; sourcePort=", tostring(column_ifexists("SourcePort_d", "")),
 "; destination=", tostring(column_ifexists("DestinationIp_s", "")), ":", tostring(column_ifexists("DestinationPort_d", "")),
 "; fqdn=", tostring(column_ifexists("Fqdn_s", "")), "; dnsQuery=", tostring(column_ifexists("QueryName_s", "")),
 "; dnsResponse=", tostring(column_ifexists("ResponseCode_s", "")), "; dnsQueryId=", tostring(column_ifexists("QueryId_d", "")),
 "; rule=", tostring(column_ifexists("Rule_s", "")), "; reason=", tostring(column_ifexists("ActionReason_s", "")))), 0, 4096),
 DiagnosticAction=coalesce(tostring(column_ifexists("action_s", "")), tostring(column_ifexists("Action_s", ""))),
 DiagnosticSourceIp=coalesce(tostring(column_ifexists("SourceIP", "")),
 tostring(column_ifexists("SourceIp", "")), tostring(column_ifexists("source_ip_s", ""))),
 ItemId=tostring(column_ifexists("_ItemId", ""))
{cutoff}
| extend EventId=hash_sha256(tostring(pack_array(ResourceId, ObservedAt, Kind, DiagnosticCategory,
 DiagnosticOperation, DiagnosticMessage, DiagnosticAction, DiagnosticSourceIp, ItemId))),
 Payload=tostring(pack("category", DiagnosticCategory, "operation", DiagnosticOperation,
 "message", DiagnosticMessage, "action", DiagnosticAction, "sourceIp", DiagnosticSourceIp))
| summarize arg_max(IngestedAt, *) by EventId
| top 250 by ObservedAt desc
| project EventId, ObservedAt, IngestedAt, Source, Kind, Payload, ResourceId
"""


def normalize(row, workspace, now, family):
    if family in ("windows", "linux", "hmi"):
        result = normalize_evidence(row, workspace, now)
        if result["kind"] != {"windows": "windows-event", "linux": "syslog", "hmi": "hmi-audit"}[family]:
            raise ValueError("Security evidence is outside its source family")
        payload = result["payload"]
        if family == "windows" and (
                set(payload) != {"computer", "eventId", "log", "message"}
                or type(payload["eventId"]) is not int or payload["eventId"] not in WINDOWS_EVENTS
                or payload["log"] != "Security"
                or any(not isinstance(payload[key], str) or len(payload[key]) > 4096
                       for key in ("computer", "message"))):
            raise ValueError("Unexpected selected Windows Security evidence")
        if family == "linux" and (
                set(payload) != {"computer", "severity", "facility", "process", "message"}
                or not all(isinstance(value, str) and len(value) <= 4096 for value in payload.values())
                or not (payload["facility"].casefold() in ("auth", "authpriv")
                        or payload["severity"].casefold() in ("emerg", "alert", "crit", "err", "error", "warning")
                        or payload["process"].casefold() == "systemd"
                        and any(value in payload["message"].casefold() for value in ("target-", "openplc")))):
            raise ValueError("Unexpected selected Linux security/service evidence")
        return {**result, "family": family}
    if (family not in CATEGORIES or not isinstance(row, list) or len(row) != len(COLUMNS)
            or not all(isinstance(value, str) for value in row)):
        raise ValueError("Invalid security evidence row")
    event_id, observed, ingested, source, kind, raw, resource_id = row
    expected_family = "firewall" if source == "firewall" else "vpn"
    if (not re.fullmatch(r"[a-f0-9]{64}", event_id) or source not in RESOURCES
            or expected_family != family or kind != KINDS[family]
            or resource_id.casefold() != RESOURCES[source].casefold()):
        raise ValueError("Security evidence is outside the exact owned resource/family")
    seen, received = utc(observed), utc(ingested)
    if (seen > now + timedelta(minutes=1) or received > now + timedelta(minutes=1)
            or received < seen - timedelta(minutes=1) or len(raw) > 32768):
        raise ValueError("Invalid security evidence time or size")
    payload = json.loads(raw, parse_constant=invalid_constant)
    if (not isinstance(payload, dict)
            or set(payload) != {"category", "operation", "message", "action", "sourceIp"}
            or not all(isinstance(value, str) for value in payload.values())
            or payload["category"] not in CATEGORIES[family]
            or any(len(value) > 4096 for value in payload.values())):
        raise ValueError("Invalid network diagnostic payload")
    age = max(0, (now - seen).total_seconds())
    return {
        "eventId": event_id, "observedAt": observed, "ingestedAt": ingested,
        "sourceAssetId": resource_id, "sourceKind": "AzureNetworkDiagnostic",
        "kind": kind, "family": family, "payload": payload,
        "freshness": "fresh" if age <= 300 else "stale",
        "delivery": "delayed" if (received - seen).total_seconds() > 300 else "timely",
        "provenance": {"service": "AzureMonitor", "workspaceId": workspace,
                       "table": "AzureDiagnostics", "recordId": event_id},
    }


def response(records, workspace, minutes, now, failures):
    coverage = []
    for family in FAMILIES:
        matches = [record for record in records if record["family"] == family]
        coverage.append({
            "source": family,
            "status": "unavailable" if family in failures else "records-returned" if matches else "no-records-in-window",
            "returnedRecords": len(matches),
            "limitReached": len(matches) == 250,
        })
    return {
        "schemaVersion": "1", "utilityId": UTILITY, "workspaceId": workspace,
        "windowMinutes": minutes, "generatedAt": now.isoformat(),
        "status": "partial" if failures else "queried", "sourceErrors": sorted(failures),
        "records": sorted(records, key=lambda record: utc(record["observedAt"]), reverse=True),
        "coverage": coverage,
        "limitations": [
            "At most 250 records per family; not complete history or unique connection counts.",
            "Diagnostic categories may overlap; repeated rows are not independent attacks.",
            "No records is not proof of health; unavailable is not an empty successful query.",
            "VPN diagnostics do not establish Entra identity or MFA for an HMI action.",
            "No native Defender/Perception findings or Sentinel incident adapter is enabled here.",
            "The integrated security slice is not yet selectable in case drafts or mapped through IQ.",
            "Linux selection is authentication, warning/error severity and named Target/OpenPLC systemd service context, not all Syslog.",
            "Configured Windows event IDs do not prove each OS audit policy is active or every event type has arrived.",
            "No attack, causal utility impact, automatic containment or equipment-control claim.",
        ],
    }
