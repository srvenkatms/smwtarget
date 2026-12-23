"""Bounded native control-plane snapshots, not Log Analytics or XDR exports."""
from copy import deepcopy
from datetime import timedelta
import http.client
import json
import re
import ssl
from urllib.parse import urlencode

from .case_handoff import canonical_guid, unique_fields
from .evidence import SCOPE, SUBSCRIPTION, TENANT, UTILITY, VM_IDS, invalid_constant, utc
from .evidence_query import SourceUnavailable
from .security_evidence import RESOURCES
from .utility_config import configuration_digest, text

FAMILIES = ("sentinel", "defender")
VERSIONS = {"sentinel": "2024-03-01", "defender": "2022-01-01"}
COLLECTIONS = {"sentinel": "Microsoft.SecurityInsights/incidents",
               "defender": "Microsoft.Security/alerts"}
MAX_PAGE_BYTES = 2_000_000
PREFIX = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/"


class NativeSecurityEvidence:
    def __init__(self, workspace, credential, settings):
        canonical_guid(workspace)
        if (not isinstance(settings, dict) or set(settings) != {"workspaceName", "analyticRuleIds"}
                or not isinstance(settings["workspaceName"], str)
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{2,61}[a-zA-Z0-9]", settings["workspaceName"])
                or not isinstance(settings["analyticRuleIds"], list)
                or not 1 <= len(settings["analyticRuleIds"]) <= 16
                or not all(isinstance(rule, str) for rule in settings["analyticRuleIds"])
                or len(set(settings["analyticRuleIds"])) != len(settings["analyticRuleIds"])):
            raise ValueError("Explicit owned workspace and 1-16 unique reviewed analytic rule IDs required")
        for rule in settings["analyticRuleIds"]:
            canonical_guid(rule)
        self.utility, self.workspace, self.credential = UTILITY, workspace, credential
        self.workspace_resource = (PREFIX + SCOPE["resourceGroups"][1]
                                   + "/providers/Microsoft.OperationalInsights/workspaces/" + settings["workspaceName"])
        self.sentinel = self.workspace_resource + "/providers/Microsoft.SecurityInsights"
        self.rules = {self.sentinel.casefold() + "/alertrules/" + rule for rule in settings["analyticRuleIds"]}
        self.site = PREFIX + SCOPE["resourceGroups"][0]
        self.resources = {value.casefold() for value in (*VM_IDS.values(), *RESOURCES.values())}

    def _page(self, family, start, end):
        path = (self.sentinel + "/incidents" if family == "sentinel"
                else self.site + "/providers/Microsoft.Security/alerts")
        query = {"api-version": VERSIONS[family]}
        if family == "sentinel":
            query.update({"$top": "250", "$orderby": "properties/lastModifiedTimeUtc desc",
                          "$filter": f"properties/lastModifiedTimeUtc ge {start} and properties/lastModifiedTimeUtc le {end}"})
        connection = http.client.HTTPSConnection("management.azure.com", timeout=20,
                                                 context=ssl.create_default_context())
        try:
            connection.connect()
            token = self.credential.get_token("https://management.azure.com/.default", tenant_id=TENANT).token
            connection.request("GET", path + "?" + urlencode(query),
                               headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise SourceUnavailable("Native security read failed", status_code=response.status)
            raw = response.read(MAX_PAGE_BYTES + 1)
            if len(raw) > MAX_PAGE_BYTES:
                raise SourceUnavailable("Native security page exceeds its byte bound")
            value = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if (not isinstance(value, dict) or not isinstance(value.get("value"), list)
                    or value.get("error") or len(value["value"]) > 1000
                    or value.get("nextLink") is not None and not isinstance(value["nextLink"], str)):
                raise SourceUnavailable("Invalid native security collection")
            return value["value"][:250], bool(value.get("nextLink")) or len(value["value"]) >= 250
        except (OSError, http.client.HTTPException) as error:
            raise SourceUnavailable("Native security control-plane transport failed; no alternate source") from error
        finally:
            connection.close()

    def normalize(self, resource, family, as_of):
        if not isinstance(resource, dict) or not isinstance(resource.get("properties"), dict):
            raise ValueError("Native resource and properties required")
        identifier, name, kind = (resource[key] for key in ("id", "name", "type"))
        text(identifier, 2048)
        text(name, 512)
        text(kind, 128)
        properties = resource["properties"]
        if family == "sentinel":
            canonical_guid(name)
            expected = self.sentinel + "/incidents/" + name
            rules = properties.get("relatedAnalyticRuleIds")
            if (kind.casefold() != "microsoft.securityinsights/incidents"
                    or identifier.casefold() != expected.casefold()
                    or not isinstance(rules, list) or not rules
                    or not all(isinstance(rule, str) and rule.casefold() in self.rules for rule in rules)):
                return None
            observed = properties["lastModifiedTimeUtc"]
            created = utc(properties["createdTimeUtc"])
            if created > utc(observed):
                raise ValueError("Native incident creation follows its modification")
            required = ("title", "description", "severity", "status", "createdTimeUtc", "lastModifiedTimeUtc",
                        "incidentNumber", "relatedAnalyticRuleIds")
            optional = ("firstActivityTimeUtc", "lastActivityTimeUtc", "providerName", "providerIncidentId",
                        "classification", "classificationReason")
            if (properties["severity"] not in ("Informational", "Low", "Medium", "High")
                    or properties["status"] not in ("New", "Active", "Closed")
                    or type(properties["incidentNumber"]) is not int or properties["incidentNumber"] < 1):
                raise ValueError("Invalid native incident state")
            source_asset, source_kind = self.workspace_resource, "MicrosoftSentinel"
            basis = "incident-last-modified"
        elif family == "defender":
            if (kind.casefold() != "microsoft.security/locations/alerts"
                    or not re.fullmatch(re.escape(self.site) + r"/providers/Microsoft.Security/locations/"
                                        r"[a-z0-9-]+/alerts/[^/?#]{1,512}", identifier, flags=re.IGNORECASE)
                    or identifier.rsplit("/", 1)[-1] != name):
                return None
            resources = properties.get("resourceIdentifiers")
            if not isinstance(resources, list) or len(resources) > 64:
                raise ValueError("Bounded native resource associations required")
            owned = [item["azureResourceId"] for item in resources
                     if isinstance(item, dict) and item.get("type") == "AzureResource"
                     and isinstance(item.get("azureResourceId"), str)
                     and item["azureResourceId"].casefold() in self.resources]
            if not owned:
                return None
            observed = properties["timeGeneratedUtc"]
            required = ("alertDisplayName", "description", "severity", "status", "timeGeneratedUtc",
                        "systemAlertId", "alertType", "productName", "vendorName", "resourceIdentifiers")
            optional = ("startTimeUtc", "endTimeUtc", "processingEndTimeUtc", "productComponentName",
                        "intent", "isIncident")
            if (properties["severity"] not in ("Informational", "Low", "Medium", "High")
                    or properties["status"] not in ("Active", "InProgress", "Resolved", "Dismissed")
                    or properties["vendorName"] != "Microsoft"):
                raise ValueError("Invalid native Defender alert state")
            source_asset, source_kind = sorted(owned)[0], "MicrosoftDefenderForCloud"
            basis = "alert-generated"
        else:
            raise ValueError("Unsupported native security source")
        seen = utc(observed)
        if seen > as_of:
            raise ValueError("Native source is newer than the retrieval cutoff")
        projected = {key: deepcopy(properties[key]) for key in (*required, *optional) if key in properties}
        if any(key not in projected for key in required):
            raise ValueError("Required native security properties are missing")
        for key, value in projected.items():
            if key == "isIncident":
                if type(value) is not bool:
                    raise ValueError("Invalid native incident indicator")
            elif key not in ("incidentNumber", "relatedAnalyticRuleIds", "resourceIdentifiers") and (
                    not isinstance(value, str) or len(value) > 8192):
                raise ValueError("Invalid native security property type")
        payload = {"id": identifier, "name": name, "type": kind, "properties": projected}
        if "etag" in resource:
            text(resource["etag"], 512)
            payload["etag"] = resource["etag"]
        return {
            "eventId": configuration_digest([family, payload]), "observedAt": observed,
            "retrievedAt": as_of.isoformat(), "sourceAssetId": source_asset, "sourceKind": source_kind,
            "kind": "sentinel-incident" if family == "sentinel" else "defender-alert", "family": family,
            "payload": payload, "freshness": "fresh" if (as_of - seen).total_seconds() <= 300 else "stale",
            "timeBasis": basis, "history": "current-native-snapshot; not point-in-time history",
            "provenance": {"service": source_kind, "resourceId": identifier, "recordId": name,
                           "collection": COLLECTIONS[family], "apiVersion": VERSIONS[family]},
        }

    def read_window(self, utility, family, start, end, retrieved_at):
        first, last, as_of = utc(start), utc(end), utc(retrieved_at)
        if (utility != self.utility or family not in FAMILIES
                or not as_of - timedelta(days=30) <= first < last <= as_of
                or last - first > timedelta(minutes=70)):
            raise ValueError("Native source requires the admitted utility and bounded UTC window")
        resources, truncated = self._page(family, first.isoformat(), last.isoformat())
        records, excluded = [], 0
        for resource in resources:
            record = self.normalize(resource, family, as_of)
            if record is not None and first <= utc(record["observedAt"]) <= last:
                records.append(record)
            else:
                excluded += 1
        return {"utilityId": utility, "workspaceId": self.workspace, "family": family,
                "windowStart": start, "windowEnd": end, "retrievedAt": retrieved_at,
                "records": records, "truncated": truncated, "excludedRecords": excluded,
                "scannedRecords": len(resources)}

    def checked_window(self, source, utility, family, start, end, retrieved_at):
        if (source["utilityId"] != utility or source["workspaceId"] != self.workspace
                or source["family"] != family or source["windowStart"] != start
                or source["windowEnd"] != end or source["retrievedAt"] != retrieved_at
                or type(source["truncated"]) is not bool
                or not isinstance(source["records"], list) or len(source["records"]) > 250
                or any(type(source[key]) is not int or not 0 <= source[key] <= 250
                       for key in ("scannedRecords", "excludedRecords"))
                or source["scannedRecords"] != len(source["records"]) + source["excludedRecords"]):
            raise SourceUnavailable("Native envelope differs from the admitted request")
        seen = set()
        for record in source["records"]:
            rebuilt = self.normalize(record["payload"], family, utc(retrieved_at))
            if (rebuilt is None or rebuilt != record
                    or not utc(start) <= utc(record["observedAt"]) <= utc(end)
                    or record["provenance"]["resourceId"].casefold() in seen):
                raise SourceUnavailable("Native evidence scope, provenance or revision differs")
            seen.add(record["provenance"]["resourceId"].casefold())
        return deepcopy(source["records"])
