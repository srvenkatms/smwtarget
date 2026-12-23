from datetime import datetime, timedelta, timezone
import json

import pytest

from target.evidence import UTILITY, VM_IDS
from target.evidence_query import MonitorEvidence, SourceUnavailable, query_text
from target import security_evidence as security
from test_evidence import WORKSPACE
from test_evidence_api import get, portal


def network_row(source="firewall", observed=None, ingested=None):
    observed = observed or datetime.now(timezone.utc)
    ingested = ingested or observed
    category = "AzureFirewallNetworkRule" if source == "firewall" else "P2SDiagnosticLog"
    payload = {"category": category, "operation": "fixture",
               "message": "<script>Untrusted diagnostic</script>", "action": "Deny", "sourceIp": ""}
    return ["a" * 64, observed.isoformat(), ingested.isoformat(), source,
            "firewall-diagnostic" if source == "firewall" else "vpn-diagnostic",
            json.dumps(payload), security.RESOURCES[source]]


def test_network_queries_bound_exact_resources_and_remain_separate_from_host_iq_families():
    firewall, vpn = query_text("firewall", 30), query_text("vpn", 15)
    assert security.RESOURCES["firewall"] in firewall and security.RESOURCES["firewall"] not in vpn
    assert all(security.RESOURCES[source] in vpn for source in ("vpn-site", "vpn-cloud"))
    assert "ago(30m)" in firewall and "top 250" in firewall
    assert "Category in (" in vpn and "ingestion_time()" in vpn
    with pytest.raises(ValueError):
        query_text("vpn", True)
    with pytest.raises(ValueError):
        query_text("vpn", 61)


@pytest.mark.parametrize("damage", ["foreign-resource", "wrong-family", "wrong-kind", "wrong-category",
                                   "oversize", "payload-shape", "future", "time-reversal", "bad-id"])
def test_network_normalization_rejects_foreign_and_malformed_evidence(damage):
    now = datetime.now(timezone.utc)
    row = network_row()
    if damage == "foreign-resource":
        row[-1] += "-foreign"
    elif damage == "wrong-family":
        row = network_row("vpn-cloud")
    elif damage == "wrong-kind":
        row[4] = "native-defender-finding"
    elif damage == "wrong-category":
        payload = json.loads(row[5])
        payload["category"] = "P2SDiagnosticLog"
        row[5] = json.dumps(payload)
    elif damage == "oversize":
        payload = json.loads(row[5])
        payload["message"] = "x" * 4097
        row[5] = json.dumps(payload)
    elif damage == "payload-shape":
        row[5] = '{"category":"AzureFirewallNetworkRule","message":NaN}'
    elif damage == "future":
        row[1] = (now + timedelta(minutes=2)).isoformat()
    elif damage == "time-reversal":
        row[2] = (now - timedelta(minutes=2)).isoformat()
    else:
        row[0] = "not-a-record-id"
    with pytest.raises(ValueError):
        security.normalize(row, WORKSPACE, now, "firewall")


def test_security_preserves_provenance_and_delayed_delivery_not_an_attack_verdict():
    now = datetime.now(timezone.utc)
    row = network_row("vpn-cloud", now - timedelta(minutes=10), now)
    row[-1] = row[-1].upper()
    result = security.normalize(row, WORKSPACE, now, "vpn")
    assert result["delivery"] == "delayed" and result["freshness"] == "stale"
    assert result["provenance"] == {"service": "AzureMonitor", "workspaceId": WORKSPACE,
                                     "table": "AzureDiagnostics", "recordId": "a" * 64}
    assert result["payload"]["message"] == "<script>Untrusted diagnostic</script>"


@pytest.mark.parametrize("failure", ["denied", "corrupt"])
def test_network_failure_drops_whole_family_preserves_other_and_never_appears_healthy(monkeypatch, failure):
    provider = MonitorEvidence(WORKSPACE, None)
    calls = []
    def query(family, minutes):
        calls.append((family, minutes))
        if family == "firewall":
            if failure == "denied":
                raise SourceUnavailable("Fixture access denied")
            return [network_row(), []]
        return [network_row("vpn-site")] if family == "vpn" else []
    monkeypatch.setattr(provider, "query", query)
    body = provider.security_snapshot(15)
    assert calls == [(family, 15) for family in security.FAMILIES]
    assert body["status"] == "partial" and body["sourceErrors"] == ["firewall"]
    assert [record["family"] for record in body["records"]] == ["vpn"]
    coverage = {item["source"]: item["status"] for item in body["coverage"]}
    assert coverage["firewall"] == "unavailable" and coverage["vpn"] == "records-returned"


def host_row(family):
    stamp = datetime.now(timezone.utc).isoformat()
    payload = ({"computer": "fixture-operator", "eventId": 4625, "log": "Security", "message": "Fixture failed logon"}
               if family == "windows" else
               {"computer": "fixture-hmi", "severity": "info", "facility": "authpriv",
                "process": "sshd", "message": "Fixture authentication record"})
    source = "operator" if family == "windows" else "hmi"
    return ["b" * 64, stamp, stamp, source, "windows-event" if family == "windows" else "syslog",
            json.dumps(payload), VM_IDS[source]]


@pytest.mark.parametrize("family", ["windows", "linux"])
def test_security_host_feeds_preserve_native_scope_and_reject_non_security_noise(family):
    now = datetime.now(timezone.utc)
    row = host_row(family)
    record = security.normalize(row, WORKSPACE, now, family)
    assert record["family"] == family and record["sourceKind"] == "AzureMonitorHost"
    row[-1] += "-foreign"
    with pytest.raises(ValueError, match="owned"):
        security.normalize(row, WORKSPACE, now, family)
    row = host_row(family)
    payload = json.loads(row[5])
    if family == "windows":
        payload["log"] = "Application"
    else:
        payload.update(facility="daemon", process="python3", message="ordinary sample", severity="info")
    row[5] = json.dumps(payload)
    with pytest.raises(ValueError, match="selected"):
        security.normalize(row, WORKSPACE, now, family)


def test_five_feeds_are_independent_and_hmi_reuses_audit_query(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    calls = []
    def query(family, minutes):
        calls.append(family)
        if family in ("windows", "linux"):
            return [host_row(family)]
        if family == "firewall":
            raise SourceUnavailable("Fixture denied")
        return []
    monkeypatch.setattr(provider, "query", query)
    body = provider.security_snapshot(30)
    assert calls == list(security.FAMILIES)
    assert {record["family"] for record in body["records"]} == {"windows", "linux"}
    assert {item["source"] for item in body["coverage"]} == set(security.FAMILIES)
    assert query_text("hmi", 30) == query_text("audit", 30)
    assert "authpriv" in query_text("linux", 30)
    assert "EventID in (" in query_text("windows", 30)


def test_successful_empty_security_query_is_no_records_not_healthy(monkeypatch):
    provider = MonitorEvidence(WORKSPACE, None)
    monkeypatch.setattr(provider, "query", lambda *args: [])
    body = provider.security_snapshot(15)
    assert body["sourceErrors"] == [] and body["records"] == []
    assert all(item["status"] == "no-records-in-window" for item in body["coverage"])


@pytest.mark.parametrize("family", ["windows", "linux", "firewall", "vpn"])
def test_historical_security_reuses_selected_resources_with_absolute_bounds_and_retrieval_cutoff(monkeypatch, family):
    now = datetime.now(timezone.utc)
    first, last = now - timedelta(hours=3), now - timedelta(hours=2)
    row = host_row(family) if family in ("windows", "linux") else network_row(
        "firewall" if family == "firewall" else "vpn-cloud")
    row[1], row[2] = first.isoformat(), now.isoformat()
    provider, calls = MonitorEvidence(WORKSPACE, None), []
    monkeypatch.setattr(provider, "_query", lambda statement, **kwargs: calls.append((statement, kwargs)) or [row])
    source = provider.historical_window(UTILITY, family, first.isoformat(), last.isoformat(), now.isoformat())
    statement, options = calls[0]
    assert "ago(" not in statement and "now()" not in statement
    assert f"TimeGenerated between (datetime({first.isoformat()}) .. datetime({last.isoformat()}))" in statement
    assert f"IngestedAt <= datetime({now.isoformat()})" in statement
    assert statement.index("IngestedAt <=") < statement.index("top 250")
    assert options == {"timespan": "P30D"}
    assert source["records"][0]["observedAt"] == first.isoformat()
    assert source["records"][0]["ingestedAt"] == now.isoformat()
    assert source["records"][0]["family"] == family
    assert source["records"][0]["sourceAssetId"] == row[-1]
    row[1] = (first - timedelta(seconds=1)).isoformat()
    with pytest.raises(SourceUnavailable, match="family/window"):
        provider.historical_window(UTILITY, family, first.isoformat(), last.isoformat(), now.isoformat())


@pytest.mark.parametrize("damage", ["utility", "lookback", "duration", "future", "kql", "family", "mixed-window"])
def test_historical_security_rejects_unscoped_or_unbounded_requests_before_query(monkeypatch, damage):
    now = datetime.now(timezone.utc)
    first, last = now - timedelta(minutes=15), now
    utility, family = UTILITY, "firewall"
    if damage == "utility":
        utility = "other"
    elif damage == "lookback":
        first -= timedelta(days=31)
    elif damage == "duration":
        first -= timedelta(minutes=56)
    elif damage == "future":
        last += timedelta(seconds=1)
    elif damage == "family":
        family = "SecurityEvent"
    provider = MonitorEvidence(WORKSPACE, None)
    monkeypatch.setattr(provider, "_query", lambda *args, **kwargs: pytest.fail("No invalid historical query"))
    if damage == "mixed-window":
        with pytest.raises(ValueError):
            security.query_text(family, 15, start=first.isoformat(), end=last.isoformat(), retrieved_at=now.isoformat())
    else:
        start = first.isoformat() if damage != "kql" else '2026-01-01Z) | union SecurityEvent'
        with pytest.raises(ValueError):
            provider.historical_window(utility, family, start, last.isoformat(), now.isoformat())


def test_security_endpoint_shares_reader_boundary_and_returns_explicit_partial(portal):
    client, token, provider = portal
    calls = []
    provider.security_snapshot = lambda minutes: calls.append(minutes) or security.response(
        [], WORKSPACE, minutes, datetime.now(timezone.utc), {"firewall"})
    path = f"/api/utilities/{UTILITY}/security?windowMinutes=30"
    for bad_path, claims, status in (
        (path, {"roles": []}, 401),
        (path.replace(UTILITY, "other"), None, 403),
        (path.replace("30", "61"), None, 400),
        (path + "&query=arbitrary", None, 400),
        (path + "&windowMinutes=15", None, 400),
    ):
        assert get(client, token(claims), bad_path).status_code == status
    assert calls == []
    result = get(client, token(), path)
    assert result.status_code == 503 and result.json["sourceErrors"] == ["firewall"]
    assert result.headers["Cache-Control"] == "no-store" and calls == [30]
    assert client.post(path, base_url="https://portal.platform.swutgt.internal").status_code == 405
