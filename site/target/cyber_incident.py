"""Exact-incident Sentinel reader and durable initial security notification admission.

The credential requires Microsoft.SecurityInsights/incidents/read at the fixed
workspace (for example an explicitly approved Microsoft Sentinel Reader assignment).
No role assignments, discovery, native investigation, or email sends occur here.
Provider incident identifiers are retained as native metadata, not Defender ID equivalence.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import http.client
import json
import ssl
import uuid

from azure.core.exceptions import AzureError

from .case_handoff import canonical_guid, unique_fields
from .evidence import UTILITY, invalid_constant, utc
from .monitoring_email import RECIPIENT
from .utility_config import text

TENANT = "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
SUBSCRIPTION = "cdc3a3af-3639-47eb-89d6-31497f8b169f"
WORKSPACE_RESOURCE_ID = (
    f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-swutgt-u001-data/"
    "providers/Microsoft.OperationalInsights/workspaces/law-target-full-d1fe7993eaa1c"
)
SENTINEL_RESOURCE_ID = WORKSPACE_RESOURCE_ID + "/providers/Microsoft.SecurityInsights"
RULE_RESOURCE_ID = SENTINEL_RESOURCE_ID + "/alertRules/cc350529-ac4a-5943-9c92-5922b5d79f58"
TITLE = "Target lab: repeated failed local HMI sign-ins"
MAX_BYTES = 100_000


class SentinelIncidentUnavailable(RuntimeError):
    """The exact native source could not be read or admitted."""


class SentinelIncidentNotFound(SentinelIncidentUnavailable):
    """The requested exact incident does not exist in the fixed workspace."""


def _now(value):
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ValueError("An explicit UTC clock is required")
    return value


def _checked(incident, case_id, now):
    if (not isinstance(incident, dict) or incident.get("utilityId") != UTILITY
            or incident.get("incidentId") != case_id
            or incident.get("resourceId") != SENTINEL_RESOURCE_ID + "/incidents/" + case_id
            or incident.get("ruleId") != RULE_RESOURCE_ID or incident.get("title") != TITLE
            or incident.get("severity") not in ("low", "medium", "high")
            or incident.get("status") not in ("New", "Active", "Closed")):
        raise ValueError("Exact utility, incident, rule, title and native state required")
    created, modified = utc(incident["createdAt"]), utc(incident["lastModifiedAt"])
    if not now - timedelta(days=30) <= created <= modified <= now:
        raise ValueError("Incident creation and modification must be within the last 30 days")
    if type(incident["incidentNumber"]) is not int or not 1 <= incident["incidentNumber"] <= 2_147_483_647:
        raise ValueError("A native incident number is required")
    for key in ("providerIncidentId", "providerName", "sourceVersion"):
        if incident[key] is not None:
            text(incident[key], 512)
    return {key: incident[key] for key in (
        "utilityId", "incidentId", "resourceId", "ruleId", "title", "severity", "status",
        "createdAt", "lastModifiedAt", "incidentNumber", "providerIncidentId", "providerName", "sourceVersion",
    )}


class SentinelIncidentSource:
    def __init__(self, credential, *, clock=None):
        self.credential = credential
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def read(self, case_id):
        canonical_guid(case_id)
        path = SENTINEL_RESOURCE_ID + f"/incidents/{case_id}"
        connection = http.client.HTTPSConnection("management.azure.com", timeout=20,
                                                 context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://management.azure.com/.default", tenant_id=TENANT).token
            connection.request("GET", path + "?api-version=2024-03-01",
                               headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
            response = connection.getresponse()
            if response.status == 404:
                raise SentinelIncidentNotFound("Exact Sentinel incident not found")
            if response.status != 200:
                raise SentinelIncidentUnavailable("Exact Sentinel incident read failed")
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Sentinel incident response exceeds its bound")
            value = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if (not isinstance(value, dict) or "nextLink" in value or "value" in value
                    or not isinstance(value.get("id"), str) or value["id"].casefold() != path.casefold()
                    or value.get("name") != case_id
                    or not isinstance(value.get("type"), str)
                    or value["type"].casefold() != "microsoft.securityinsights/incidents"
                    or value.get("utilityId", UTILITY) != UTILITY):
                raise ValueError("Exact canonical native incident resource required")
            properties = value["properties"]
            rules = properties.get("relatedAnalyticRuleIds") if isinstance(properties, dict) else None
            if (not isinstance(properties, dict) or not isinstance(rules, list) or len(rules) != 1
                    or not isinstance(rules[0], str) or rules[0].casefold() != RULE_RESOURCE_ID.casefold()
                    or properties.get("utilityId", UTILITY) != UTILITY
                    or properties.get("severity") not in ("Low", "Medium", "High")):
                raise ValueError("Exact native analytic rule association and severity required")
            incident = {
                "utilityId": UTILITY, "incidentId": case_id, "resourceId": path,
                "ruleId": RULE_RESOURCE_ID, "title": properties["title"],
                "severity": properties["severity"].lower(), "status": properties["status"],
                "createdAt": properties["createdTimeUtc"], "lastModifiedAt": properties["lastModifiedTimeUtc"],
                "incidentNumber": properties["incidentNumber"],
                "providerIncidentId": properties.get("providerIncidentId"),
                "providerName": properties.get("providerName"), "sourceVersion": value.get("etag"),
            }
            return _checked(incident, case_id, _now(self.clock()))
        except (OSError, http.client.HTTPException, AzureError, ValueError, KeyError, TypeError):
            raise SentinelIncidentUnavailable("Exact Sentinel source unavailable or invalid") from None
        finally:
            connection.close()


class CyberIncidentRouter:
    def __init__(self, store, source, clock, recipient=RECIPIENT):
        if store.document_id != "cyber-impact" or recipient != RECIPIENT:
            raise ValueError("Isolated cyber-impact store and exact approved recipient required")
        self.store, self.source, self.clock, self.recipient = store, source, clock, recipient

    def admit(self, case_id, actor):
        canonical_guid(case_id)
        canonical_guid(actor)
        observed = self.source.read(case_id)
        now = _now(self.clock())
        incident = deepcopy(_checked(observed, case_id, now))
        message_id = "security-" + uuid.uuid5(uuid.NAMESPACE_URL,
                                             f"smwtarget/{UTILITY}/security-incident/{case_id}").hex
        summary = (
            "Sentinel detected repeated failed local HMI sign-ins: a suspicious-access event, "
            "not established compromise or operational impact. Native investigation, independent "
            "review and impact assessment are pending."
        )

        def enqueue(state):
            case = state["cases"].setdefault(case_id, {"id": case_id, "utilityId": UTILITY})
            if case.get("utilityId", UTILITY) != UTILITY or case.get("id", case_id) != case_id:
                raise ValueError("Stored incident case is outside the admitted scope")
            if case.get("initialNotificationId", message_id) != message_id:
                raise ValueError("Stored initial notification identity differs")
            already_admitted = "initialNotificationId" in case
            case["securityIncident"] = deepcopy(incident)
            case["initialNotificationId"] = message_id
            existing = state["notifications"].get(message_id)
            if existing and any(existing.get(key) != value for key, value in {
                    "kind": "cybersecurity-initial", "caseId": case_id, "utilityId": UTILITY,
                    "messageId": message_id, "recipient": self.recipient}.items()):
                raise ValueError("Stored notification identity differs")
            if not already_admitted and existing is None:
                state["notifications"][message_id] = {
                    "kind": "cybersecurity-initial", "messageId": message_id, "utilityId": UTILITY,
                    "caseId": case_id, "recipient": self.recipient, "status": "pending", "attempts": 0,
                    "severity": incident["severity"], "summary": summary, "lease": None,
                    "createdAt": now.isoformat(), "admittedBy": actor,
                }
        saved = self.store.mutate(UTILITY, enqueue)
        return deepcopy(saved["cases"][case_id])
