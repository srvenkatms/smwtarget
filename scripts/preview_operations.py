"""Loopback-only read-only fixtures through production Flask routes/templates/controllers."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import uuid

from flask import Flask, abort, jsonify, make_response, redirect, request
import jwt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "site"))
from target.evidence import METRICS, PortalSettings, normalize, response
from target.evidence_api import create_app
from target.evidence_query import SourceUnavailable
from target.cyber_review_api import create_cyber_review_app
from target.native_security import NativeSecurityEvidence
from target.security_alerts import SecurityAlerts
from target.monitoring_history import snapshot
from target.monitoring_state import _initial
from target.monitoring_workflow import _identity
from target.utility_scope import synthetic_event_id

UTILITIES = ("utility-demo-001", "utility-sync")
WORKSPACE = "11111111-1111-4111-8111-111111111111"
MODES = ("loaded", "empty", "error", "unauthorized", "signed-out", "partial", "security-denied", "not-configured")
BANNER = """<aside class="operations-panel" aria-label="Preview fixture">
<strong>FICTIONAL LOCAL FIXTURES / NOT DEPLOYED / NO AZURE, MODELS OR WRITES</strong>
<p>Actual production routes, templates and browser controllers; only read dependencies and the local session are fixtures.
No real utility data, approvals or findings. Case times are relative to each read. Preview navigation:</p>
<p><a href="/preview/loaded">Loaded</a> | <a href="/preview/empty">Empty</a> |
<a href="/preview/error">Source outage</a> | <a href="/preview/unauthorized">Utility denied</a> |
<a href="/preview/signed-out">Signed out</a> | <a href="/preview/partial">Partial security source</a> |
<a href="/preview/security-denied">Security permission denied</a> |
<a href="/preview/not-configured">Native binding absent</a></p></aside>"""


def document(utility, now):
    value = _initial(utility)
    for index, (hours, tag, severity, status) in enumerate([
        (1, "ClResidual / below-minimum", "high", "awaiting-human-review"),
        (5, "TankLevelPct / above-maximum", "medium", "pending-mon07"),
        (48, "TankLevelPct / below-minimum", "low", "human-reviewed-accept"),
        (240, "ClResidual / above-maximum", "medium", "held-unknown"),
    ]):
        key = str(uuid.UUID(int=(100 if utility == UTILITIES[0] else 200) + index))
        field, condition = tag.split(" / ")
        value["cases"][key] = {
            "id": key, "utilityId": utility, "kind": "potential-concern", "incidentStatus": "not-confirmed",
            "tag": field, "condition": condition, "severity": severity,
            "firstObservedAt": (now - timedelta(hours=hours, minutes=5)).isoformat(),
            "lastObservedAt": (now - timedelta(hours=hours)).isoformat(),
        }
        value["followUps"][_identity("monitoring-follow-up", key)] = {
            "concernId": key, "utilityId": utility, "status": status,
            "review": {"decision": "FICTIONAL recorded review"} if index == 2 else None,
        }
    return value


def create_preview(port=8846):
    origin = f"http://127.0.0.1:{port}"
    settings = PortalSettings(
        "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444",
        WORKSPACE, "https://portal.fixture.swutgt.internal",
        {"22222222-2222-4222-8222-222222222222": list(UTILITIES)})
    mode = {"value": "loaded"}

    def authorize(token):
        if token != "fictional-loopback-reader" or mode["value"] == "signed-out":
            raise jwt.InvalidTokenError("Local fixture sign-in unavailable")
        return UTILITIES[:1] if mode["value"] == "unauthorized" else UTILITIES

    def source(utility):
        def history(scope, *, include_cases=False):
            if mode["value"] == "error":
                raise RuntimeError("FICTIONAL source storage outage")
            now = datetime.now(timezone.utc)
            value = _initial(scope) if mode["value"] == "empty" else document(scope, now)
            return snapshot(value, scope, now, include_cases=include_cases)

        def evidence(minutes):
            if mode["value"] == "error":
                raise SourceUnavailable("FICTIONAL evidence source outage")
            now = datetime.now(timezone.utc)
            records = []
            if mode["value"] != "empty":
                payload = dict.fromkeys(METRICS, 0.0)
                payload.update(TankLevelPct=72, ClResidual=0.18, PumpState=1, DoseRate=1.2)
                if utility == "utility-sync":
                    payload.update(SyntheticRunId=str(uuid.UUID(int=300)), SyntheticScenario="concern")
                event_id = (synthetic_event_id(utility, payload["SyntheticRunId"], "plant", 0)
                            if utility == "utility-sync" else str(uuid.UUID(int=400)))
                records = [normalize([event_id, now.isoformat(), now.isoformat(),
                                      "plant", "process", json.dumps(payload), ""], WORKSPACE, now, utility=utility)]
            return response(records, WORKSPACE, minutes, now, set(), utility=utility)
        return SimpleNamespace(snapshot=evidence), SimpleNamespace(history=history)

    demo, monitoring = source(UTILITIES[0])
    sync, sync_monitoring = source(UTILITIES[1])
    production = create_app(settings, demo, SimpleNamespace(authorize=authorize),
                            monitoring_runtime=monitoring,
                            utility_sync_services={"evidence": sync, "monitoring": sync_monitoring})
    rule = "55555555-5555-4555-8555-555555555555"
    incident = "66666666-6666-4666-8666-666666666666"
    native = NativeSecurityEvidence(WORKSPACE, None, {"workspaceName": "law-target-fixture", "analyticRuleIds": [rule]})

    def alert_query(statement, **options):
        if mode["value"] == "error":
            raise SourceUnavailable("FICTIONAL Sentinel table unavailable", status_code=503)
        if mode["value"] == "empty":
            return []
        bounds = re.search(r"SecurityAlert\s*\| where TimeGenerated between "
                           r"\(datetime\((.+?)\) \.\. datetime\((.+?)\)\)", statement)
        start, end = (datetime.fromisoformat(value) for value in bounds.groups())
        return [[f"fictional-alert-{index}", "Azure Security Center", "Microsoft", "Fictional native product",
                 (end - timedelta(hours=hours)).isoformat(), incident, [rule]]
                for index, hours in enumerate((1, 5, 48))
                if end - timedelta(hours=hours) >= start]

    def cloud_alerts(family, start, end):
        if mode["value"] in ("error", "partial"):
            raise SourceUnavailable("FICTIONAL Defender source failure",
                                    status_code=403 if mode["value"] == "partial" else 503)
        if mode["value"] == "empty":
            return [], False
        now = datetime.fromisoformat(end)
        resources = []
        for index in (0, 3):
            name = f"fictional-alert-{index}"
            resources.append({
                "id": native.site + "/providers/Microsoft.Security/locations/westus3/alerts/" + name,
                "name": name, "type": "Microsoft.Security/locations/alerts",
                "properties": {
                    "alertDisplayName": "FICTIONAL alert, not a real finding", "description": "",
                    "severity": "Low", "status": "Active",
                    "timeGeneratedUtc": (now - timedelta(hours=1)).isoformat(),
                    "systemAlertId": name, "alertType": "fixture", "productName": "Azure Security Center",
                    "vendorName": "Microsoft", "resourceIdentifiers": [
                        {"type": "AzureResource", "azureResourceId": sorted(native.resources)[0]}],
                }})
        return resources, False

    native._page = cloud_alerts
    alert_evidence = SimpleNamespace(utility=UTILITIES[0], workspace=WORKSPACE, _query=alert_query)
    alerts = SecurityAlerts(native, alert_evidence)

    def security_identity(bearer, **options):
        authorize(bearer)
        return ("77777777-7777-4777-8777-777777777777" if mode["value"] == "security-denied"
                else "22222222-2222-4222-8222-222222222222")

    cyber = create_cyber_review_app(settings,
        SimpleNamespace(store=SimpleNamespace(read_existing=lambda utility: {"cases": {}})),
        {"22222222-2222-4222-8222-222222222222": {UTILITIES[0]: ["view"]}},
        reader=SimpleNamespace(identity=security_identity),
        alert_reader=SimpleNamespace(read=lambda utility, hours: (
            SecurityAlerts(None, None).read(utility, hours) if mode["value"] == "not-configured"
            else alerts.read(utility, hours))))
    from werkzeug.middleware.dispatcher import DispatcherMiddleware
    production.wsgi_app = DispatcherMiddleware(production.wsgi_app, {"/cyber-review": cyber.wsgi_app})
    production.config["CYBER_REVIEW_ENABLED"] = True
    production.config["WORKSPACE_SESSION_ENABLED"] = True
    production.config["TEMPLATES_AUTO_RELOAD"] = True
    preview = Flask("operations_fixture_preview", static_folder=None)

    @preview.before_request
    def local_only():
        if request.host != f"127.0.0.1:{port}" or request.remote_addr != "127.0.0.1":
            abort(403)
        if request.method not in ("GET", "HEAD"):
            abort(405, "Preview is read-only. No reviews, sign-out writes or processing permitted.")

    @preview.get("/preview/<selected>")
    def select_mode(selected):
        if selected not in MODES:
            abort(404)
        result = redirect("/#dashboard")
        result.set_cookie("fixture-mode", selected, httponly=True, samesite="Strict")
        return result

    @preview.get("/auth/session")
    def session():
        selected = request.cookies.get("fixture-mode", "loaded")
        if selected == "signed-out":
            return jsonify(authenticated=False)
        return jsonify(authenticated=True, expiresAt=datetime.now(timezone.utc).timestamp() * 1000 + 3600000,
                       csrfToken="f" * 43)

    @preview.get("/", defaults={"path": ""})
    @preview.get("/<path:path>")
    def read(path):
        if not (path in ("", "portal-config", "cases/", "utilities/utility-sync/")
                or path.startswith(("static/", "api/", "cyber-review/api/"))):
            abort(404, "No live integration in this preview.")
        selected = request.cookies.get("fixture-mode", "loaded")
        mode["value"] = selected if selected in MODES else "loaded"
        with production.test_client() as client:
            result = client.get("/" + path, query_string=request.query_string.decode("ascii"),
                                base_url=settings.origin, headers={
                                    "X-Forwarded-Proto": "https", "Authorization": "Bearer fictional-loopback-reader"})
        body = result.get_data()
        if path == "portal-config":
            value = result.json
            value["origin"] = origin
            body = json.dumps(value).encode()
        elif result.mimetype == "text/html":
            boundary = body.index(b">", body.index(b"<body")) + 1
            body = body[:boundary] + BANNER.encode() + body[boundary:]
        outgoing = make_response(body, result.status_code)
        outgoing.headers.update(result.headers)
        outgoing.headers.pop("Content-Length", None)
        return outgoing

    return preview


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8846)
    args = parser.parse_args()
    # Single-threaded dependency mode is isolated to this loopback preview process.
    create_preview(args.port).run(host="127.0.0.1", port=args.port, threaded=False, use_reloader=False)
