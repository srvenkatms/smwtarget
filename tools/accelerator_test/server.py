"""Loopback-only test operator UI, kept outside the production web application."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path
import re
import secrets
import threading
import time
import uuid

from flask import Flask, abort, jsonify, request

from .scenarios import EXPECTED_OUTCOMES, fixture

ROOT = Path(__file__).resolve().parents[2]
LOG = logging.getLogger(__name__)
TERMINAL_STAGES = {"completed", "monitoring-passed", "failed-expectation", "failed",
                   "blocked-readiness", "awaiting-recipient-confirmation"}


class Runs:
    def __init__(self, cloud, directory, *, wait_seconds=300, poll_seconds=10, sentinel_test=None):
        self.cloud, self.directory = cloud, Path(directory)
        self.sentinel_test = sentinel_test
        self.directory.mkdir(parents=True, exist_ok=True)
        self.wait_seconds, self.poll_seconds = wait_seconds, poll_seconds
        self.lock = threading.Lock()
        self.current = None
        receipts = list(self.directory.glob("*.json"))
        if receipts:
            path = max(receipts, key=lambda item: item.stat().st_mtime_ns)
            value = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(value, dict) or str(uuid.UUID(path.stem)) != path.stem
                    or value.get("runId") != path.stem or not isinstance(value.get("stage"), str)
                    or not isinstance(value.get("events"), list)):
                raise ValueError(f"Invalid latest test receipt: {path.name}; inspect it before starting the harness")
            self.current = value
            if value["stage"] not in TERMINAL_STAGES:
                self.current["interrupted"] = True
                LOG.warning("Restored interrupted run %s; outcome must be verified, never automatically replayed",
                            value["runId"])

    def read(self):
        with self.lock:
            return deepcopy(self.current)

    def update(self, stage, **details):
        with self.lock:
            value = deepcopy(self.current)
            value.update(stage=stage, **details)
            value["events"].append({"stage": stage, "at": datetime.now(timezone.utc).isoformat()})
            self.persist(value)

    def persist(self, value):
        path = self.directory / (value["runId"] + ".json")
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
        temporary.replace(path)
        self.current = value

    def confirm_delivery(self, body):
        with self.lock:
            value = deepcopy(self.current)
            workflow = value.get("assessment", {}).get("workflow", {}) if value else {}
            delivery = workflow.get("delivery") or {}
            cases = workflow.get("cases", [])
            if (not value or value["stage"] != "awaiting-recipient-confirmation" or workflow.get("error")
                    or body.get("received") is not True
                    or len(cases) != 1 or delivery.get("serviceStatus") != "Succeeded"
                    or body != {"runId": value["runId"], "caseId": cases[0]["id"], "received": True,
                                "messageId": delivery.get("messageId"), "operationId": delivery.get("operationId")}):
                raise ValueError("Confirm only the current case's email after checking the matching message; no submission or resend")
            now = datetime.now(timezone.utc).isoformat()
            workflow["recipientDelivery"] = "operator-confirmed"
            workflow["recipientConfirmation"] = {**body, "at": now, "source": "operator-reported"}
            value.update(stage="completed", passed=True)
            value["assessment"]["passed"] = True
            value["events"].append({"stage": "recipient-confirmed", "at": now})
            self.persist(value)
            return deepcopy(value)

    def record_followup(self, run_id, verified):
        """Attach a verified installed-runtime readback without replaying the initial run."""
        with self.lock:
            value = deepcopy(self.current)
            workflow = value.get("assessment", {}).get("workflow", {}) if value else {}
            cases = workflow.get("cases", [])
            projection = verified.get("projection", {})
            if (not value or value["runId"] != run_id or value["stage"] != "completed"
                    or len(cases) != 1 or projection.get("caseId") != cases[0]["id"]
                    or projection.get("utilityId") != "utility-demo-001"
                    or verified.get("protectedRecordsUnchanged") is not True
                    or verified.get("caseAndInitialRecordsUnchanged") is not True
                    or not isinstance(verified.get("sourceHashes"), dict)
                    or not verified["sourceHashes"] or not isinstance(verified.get("revision"), str)):
                raise ValueError("Only a verified matching existing-case readback can extend the original receipt")
            value["followup"] = deepcopy(verified)
            value["events"].append({"stage": "followup-readback-recorded",
                                    "at": datetime.now(timezone.utc).isoformat()})
            self.persist(value)
            return deepcopy(value)

    def start(self, previous_run_id=None, scenario="normal"):
        if scenario not in EXPECTED_OUTCOMES and scenario != "sentinel":
            raise ValueError("Unsupported test scenario")
        if scenario == "sentinel" and self.sentinel_test is None:
            raise ValueError("The real Sentinel incident/initial-email test has not been explicitly armed")
        if scenario == "concern" and not getattr(self.cloud, "allow_workflow_test", False):
            raise ValueError("The real case/email test has not been explicitly armed")
        with self.lock:
            current_id = self.current["runId"] if self.current else None
            if current_id != previous_run_id:
                raise ValueError("The current run changed; show its result before requesting a fresh run")
            if self.current and (self.current["stage"] not in TERMINAL_STAGES or self.current.get("interrupted")
                                 or self.current["stage"] == "awaiting-recipient-confirmation"):
                raise ValueError("The current run is still active or its outcome is unconfirmed; no new run submitted")
            self.current = {"runId": str(uuid.uuid4()), "scenario": scenario, "stage": "preflight",
                            "mode": "actual-azure-monitoring" if scenario == "sentinel" else "actual-test",
                            "events": [], "passed": False}
        self.update("preflight")
        value = self.read()
        thread = threading.Thread(target=self.execute, daemon=True)
        thread.start()
        return value

    def execute(self):
        try:
            if self.current["scenario"] == "sentinel":
                self.sentinel_test.execute(self.cloud, self.current["runId"], self.update)
                return
            binding = self.cloud.inspect()
            if binding.get("sentinelMonitoring", {}).get("configuredEnabled") is True:
                raise RuntimeError("Direct assessment tests require paused Monitoring; select Sentinel to observe "
                                   "the enabled worker instead. No records generated or worker settings changed")
            if self.current["scenario"] == "concern":
                self.cloud.authorize_workflow()
            self.update("context-binding-verified", configurationVersion=binding["configurationVersion"],
                        scope="Process assessment with existing IQ history; not a security all-clear")
            plan = fixture(self.current["scenario"], self.current["runId"],
                           datetime.now(timezone.utc) - timedelta(seconds=1), binding["policy"])
            # Persist intent before either irreversible operation; failed/unknown writes are never replayed.
            self.update("upload-submitted", plan=plan)
            self.cloud.upload(plan)
            self.update("awaiting-ingestion",
                        ingestion={"expected": len(plan["records"]), "queryable": 0, "complete": False})
            deadline = time.monotonic() + self.wait_seconds
            while True:
                ingestion = self.cloud.observe(plan)
                self.update("awaiting-ingestion", ingestion=ingestion)
                if ingestion["complete"]:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("Ingestion confirmation timed out; no re-upload or substituted result")
                time.sleep(self.poll_seconds)
            self.update("ingestion-verified")
            self.update("assessment-submitted")
            result = self.cloud.assess(plan)
            stage = ("failed-expectation" if result["passed"] is False else
                     "awaiting-recipient-confirmation" if result.get("workflow") else "completed")
            self.update(stage,
                        assessment=result, passed=result["passed"])
        except Exception as error:
            LOG.exception("Harness run failed; no automatic replay")
            details = {"type": type(error).__name__, "message": str(error)[:2000]}
            if isinstance(getattr(error, "status_code", None), int):
                details["httpStatus"] = error.status_code
            response = getattr(error, "response", None)
            if response is not None and response.headers.get("x-ms-request-id"):
                details["requestId"] = response.headers["x-ms-request-id"]
            self.update("failed", error=details, passed=False,
                        **({"status": "failed"} if self.current["scenario"] == "sentinel" else {}))


def page(token, allow_workflow_test=False, hmi_receipts_enabled=False, sentinel_enabled=False,
         sentinel_execution_enabled=False, sentinel_generation_enabled=False):
    source = (ROOT / "docs" / "simulations" / "data-decision-simulation.html").read_text(encoding="utf-8")
    # Only the external harness adds write-capable controls. Canonical/deployed simulation stays offline.
    source = "\n".join(line for line in source.splitlines()
                       if '<meta http-equiv="Content-Security-Policy"' not in line)
    source = source.replace("</style>", """
    .node.skipped rect { fill: #f4f6f8; stroke: #cbd5df; stroke-dasharray: none; }
    .node.skipped text { fill: #5f6f7c; }
    .node.partial rect { fill: #fff7df; stroke: #bd790b; stroke-dasharray: none; }
    .node.evidence-gap rect { fill: #fff7df; stroke: #bd790b; stroke-width: 3; stroke-dasharray: none; }
    .node.evidence-gap .tag { fill: #825506; }
    .actual-flow .edge:not(.visited) { opacity: .25; }
    #actual-flow-status { margin: 0; border-bottom: 1px solid #d6e0e9; font-weight: 650; }
    #actual-flow-status[data-outcome="insufficient-evidence"] { background: #fff7df; color: #825506; }
    #actual-flow-status[data-outcome="no-concern"] { background: #eaf7f0; }
    </style>""", 1)
    flow_heading = "<h2>Data, decision and notification flow</h2>"
    source = source.replace(flow_heading, flow_heading +
                            '<p id="actual-flow-status" class="inset" role="status" hidden></p>', 1)
    addition = (
        '<button id="generate" type="button">Generate test data</button>'
        '<button id="show-result" type="button">Show test result</button>'
        f'<input id="harness-token" type="hidden" value="{token}">'
        f'<input id="workflow-test-enabled" type="hidden" value="{str(allow_workflow_test).lower()}">'
        f'<input id="hmi-receipts-enabled" type="hidden" value="{str(hmi_receipts_enabled).lower()}">'
        f'<input id="sentinel-test-enabled" type="hidden" value="{str(sentinel_enabled).lower()}">'
        f'<input id="sentinel-execution-enabled" type="hidden" value="{str(sentinel_execution_enabled).lower()}">'
        f'<input id="sentinel-generation-enabled" type="hidden" value="{str(sentinel_generation_enabled).lower()}">'
    )
    source = source.replace('<button id="step">', addition + '<button id="step">', 1)
    panel = ('<section class="panel" id="actual-test" aria-live="polite"><h2>Actual WaterGuard test</h2>'
             '<div class="inset"><p id="actual-status">Select Normal operation or HMI health only to generate test data. '
             'Play simulation never ingests data.</p>'
             '<button id="confirm-delivery" type="button" hidden>Confirm I received the matching test email</button>'
             '<pre id="actual-details"></pre></div></section>')
    source = source.replace('<div class="metrics"', panel + '<div class="metrics"', 1)
    source = source.replace("Observed simulation result", "Observed result (see mode)")
    source = source.replace("<span>Simulated notices delivered</span>",
                            '<span id="notice-label">Simulated notices delivered</span>', 1)
    source = source.replace("<h2>Notification delivery - simulated only</h2>",
                            '<h2 id="notification-heading">Notification delivery - simulated only</h2>', 1)
    source = source.replace('<option value="gap">Missing evidence, no established security concern</option>',
                            '<option value="gap">HMI health only; no new plant readings</option>', 1)
    source = source.replace('</select>', '<option value="concern"' +
                            ('' if allow_workflow_test else ' disabled') +
                            '>Low chlorine: real case and one test email</option></select>', 1)
    if hmi_receipts_enabled:
        source = source.replace('</select>', '<option value="hmi">Repeated failed HMI logins: actual synthetic test progress</option></select>', 1)
    if sentinel_enabled or sentinel_generation_enabled:
        label = ("Sentinel to Monitoring: generate real Azure test data" if sentinel_generation_enabled else
                 "Sentinel to IQ: actual Azure intake progress" if sentinel_execution_enabled else
                 "Sentinel flow: synthetic fixture and Azure readiness (not executed)")
        source = source.replace('</select>', f'<option value="sentinel">{label}</option></select>', 1)
    source = re.sub(
        r"<footer>.*?</footer>",
        "<footer>Two separate modes: Play simulation runs the browser-only illustration. "
        "Generate test data writes six process/health records (normal or low-chlorine) or three HMI health-only records "
        "to the private lab workspace and invokes the real installed assessor. IQ may use existing history; "
        "no empty-window restriction is applied. Production evidence gates remain unchanged. Test receipts are local. "
        "Only the explicitly armed low-chlorine scenario runs one real Monitoring workflow tick, saves a case/outbox "
        "and attempts one labeled email to the existing approved recipient. Service success is not inbox delivery. "
        "The harness does not change scheduler settings. Generation does not run later historical/advisory stages; an explicitly attached "
        "verified existing-case continuation reports those actual calls separately. Human review requires native signed-in "
        "administration. No equipment control or automatic resolution is performed. "
        "When configured, Repeated failed HMI logins is a separate read-only view of its actual synthetic-run receipts: "
        "generation, ingestion, five agent stages and two test-email states. Viewing it never generates or replays operations. "
        "The separate Sentinel intake view reads actual native detection, playbook, initial email and private IQ receipts; "
        "it does not claim that later AI/advisory stages ran. "
        "When explicitly armed, Generate test data for Sentinel submits 67 synthetic incident-window records and "
        "up to 13 six-record current-telemetry batches. It can create a real Sentinel incident and initial test email "
        "to the existing approved recipient. It observes the same packet in the already enabled Monitoring worker; "
        "it never invokes that worker a second time. Missing prerequisites block the test before ingestion. "
        "Perception remains separately gated and is never invoked by this control. "
        "An administrator-only loopback harness is not a production application endpoint.</footer>",
        source, flags=re.S)
    return source.replace("</body>", '<script src="/harness.js"></script></body>')


def create_app(runs, origin, *, hmi_receipts=None, sentinel_preparation=None, sentinel_execution=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 1024
    token = secrets.token_urlsafe(32)
    host = origin.removeprefix("http://")
    allow_workflow_test = getattr(runs.cloud, "allow_workflow_test", False)
    sentinel_generation_enabled = getattr(runs, "sentinel_test", None) is not None

    @app.before_request
    def boundary():
        if request.host != host or request.remote_addr not in ("127.0.0.1", "::1"):
            abort(403)
        if request.headers.get("Origin") not in (None, origin):
            abort(403)
        if request.path.startswith("/api/"):
            if not secrets.compare_digest(request.headers.get("X-Harness-Token", ""), token):
                abort(403)
        if request.method == "POST" and request.headers.get("Origin") != origin:
            abort(403)

    @app.after_request
    def headers(response):
        html = page(token, allow_workflow_test, hmi_receipts is not None,
                    sentinel_preparation is not None or sentinel_execution is not None, sentinel_execution is not None,
                    sentinel_generation_enabled)
        import base64
        hashes = {
            tag: " ".join("'sha256-" + base64.b64encode(hashlib.sha256(block.encode()).digest()).decode() + "'"
                          for block in re.findall(fr"<{tag}>(.*?)</{tag}>", html, re.S))
            for tag in ("script", "style")
        }
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": f"default-src 'none'; script-src 'self' {hashes['script']}; "
                f"style-src {hashes['style']}; connect-src 'self'; img-src data:; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        })
        return response

    @app.get("/")
    def index():
        return page(token, allow_workflow_test, hmi_receipts is not None,
                    sentinel_preparation is not None or sentinel_execution is not None, sentinel_execution is not None,
                    sentinel_generation_enabled)

    @app.get("/harness.js")
    def javascript():
        return app.response_class(Path(__file__).with_name("harness.js").read_text(encoding="utf-8"), mimetype="text/javascript")

    @app.get("/api/run")
    def status():
        return jsonify(runs.read())

    @app.get("/api/hmi-run")
    def hmi_status():
        if hmi_receipts is None:
            abort(404)
        try:
            return jsonify(hmi_receipts.read())
        except (ValueError, KeyError, OSError) as error:
            LOG.warning("HMI receipt read failed: %s", type(error).__name__)
            return jsonify({"error": str(error)[:500]}), 409

    @app.get("/api/sentinel-preparation")
    def sentinel_status():
        if sentinel_preparation is None:
            abort(404)
        try:
            return jsonify(sentinel_preparation.read())
        except (ValueError, KeyError, OSError) as error:
            LOG.warning("Sentinel preparation read failed: %s", type(error).__name__)
            return jsonify({"error": str(error)[:500]}), 409

    @app.get("/api/sentinel-execution")
    def sentinel_execution_status():
        if sentinel_execution is None:
            abort(404)
        try:
            return jsonify(sentinel_execution.read())
        except (ValueError, KeyError, OSError) as error:
            LOG.warning("Sentinel execution read failed: %s", type(error).__name__)
            return jsonify({"error": str(error)[:500]}), 409

    @app.post("/api/run")
    def generate():
        body = request.get_json()
        if (not isinstance(body, dict) or set(body) != {"scenario", "previousRunId"}
                or not isinstance(body["scenario"], str)
                or body["scenario"] not in EXPECTED_OUTCOMES
                and not (body["scenario"] == "sentinel" and sentinel_generation_enabled)):
            abort(400, "Only admitted test scenarios with an explicit previousRunId are implemented")
        previous = body["previousRunId"]
        if previous is not None:
            try:
                canonical = isinstance(previous, str) and str(uuid.UUID(previous)) == previous
            except ValueError:
                canonical = False
            if not canonical:
                abort(400, "previousRunId must be a canonical UUID or null")
        try:
            value = runs.start(previous, body["scenario"])
        except ValueError as error:
            abort(409, str(error))
        return jsonify(value), 202

    @app.post("/api/run/recipient-confirmation")
    def confirm_delivery():
        body = request.get_json()
        if not isinstance(body, dict):
            abort(400, "A matching current-run email confirmation is required")
        try:
            return jsonify(runs.confirm_delivery(body))
        except ValueError as error:
            abort(409, str(error))

    return app
