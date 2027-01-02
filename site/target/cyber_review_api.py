"""Opt-in authenticated JSON review API; configuration grants alone do not admit it."""
import json
import logging

from azure.core.exceptions import AzureError
from flask import Flask, abort, g, jsonify, request
import jwt

from .case_handoff import unique_fields
from .cyber_review import CyberReviewConflict, CyberReviewDenied, CyberReviewNotFound, checked_assignments
from .evidence import UTILITY, invalid_constant
from .evidence_api import EntraReader
from .monitoring_state import WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from .utility_config import fields

LOG = logging.getLogger(__name__)


def create_cyber_review_app(settings, workflow, assignments, reader=None, impact=None, coordinator=None,
                           alert_reader=None):
    grants = checked_assignments(assignments)
    reader = reader or EntraReader(settings)
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 100_000

    @app.before_request
    def boundary():
        secure = (request.headers.get("X-Forwarded-Proto") == "https"
                  if settings.hosting_mode == "container-apps" else request.is_secure)
        if not secure or request.host != settings.origin.removeprefix("https://"):
            abort(403, "Reviewed private HTTPS origin required")
        if request.method not in ("GET", "HEAD", "POST"):
            abort(405)
        if (request.headers.get("Origin") not in (None, settings.origin)
                or request.method == "POST" and request.headers.get("Origin") != settings.origin):
            abort(403, "Explicit same-origin header required for case changes")
        if request.args and request.endpoint != "security_alerts":
            abort(400, "Case review does not accept query parameters")
        token = request.headers.get("Authorization", "")
        try:
            bearer = token[7:] if token.startswith("Bearer ") else ""
            if any(key.startswith("role:") for key in grants):
                g.actor, g.grants = reader.assigned_identity(bearer, grants)
            else:
                g.actor = reader.identity(bearer, scope="Configuration.Manage", role="Configuration.Administrator")
                g.grants = grants.get(g.actor, {})
        except jwt.PyJWKClientConnectionError:
            LOG.exception("Cyber-review identity service unavailable")
            abort(503, "Identity verification unavailable")
        except (jwt.InvalidTokenError, jwt.PyJWKClientError, ValueError, KeyError, TypeError):
            LOG.warning("Cyber-review authentication denied; claims not logged")
            abort(401, "Delegated administrator scope and role required")
        if not g.grants:
            abort(403, "No explicit cyber-review assignment")

    @app.after_request
    def headers(response):
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        })
        return response

    def denied(error):
        return jsonify(error=error.description), error.code
    for code in (400, 401, 403, 404, 405, 409, 413, 415, 503):
        app.register_error_handler(code, denied)

    @app.errorhandler(CyberReviewDenied)
    def review_denied(error):
        LOG.warning("Cyber-review authority/source binding denied")
        return jsonify(error=str(error)), 403

    @app.errorhandler(WorkflowConflict)
    @app.errorhandler(CyberReviewConflict)
    def conflict(error):
        LOG.warning("Cyber-review revision conflict; caller must reload")
        return jsonify(error=str(error)), 409

    @app.errorhandler(WorkflowCapacity)
    @app.errorhandler(WorkflowUnavailable)
    @app.errorhandler(AzureError)
    @app.errorhandler(RuntimeError)
    @app.errorhandler(KeyError)
    def unavailable(error):
        LOG.exception("Cyber-review source or private persistence unavailable")
        return jsonify(error="Cyber-review source/storage unavailable; no handoff authorized"), 503

    @app.errorhandler(ValueError)
    @app.errorhandler(TypeError)
    @app.errorhandler(UnicodeError)
    def invalid(error):
        LOG.warning("Invalid cyber-review request or source contract; content not logged")
        return jsonify(error="Invalid cyber-review input or source contract"), 400

    @app.errorhandler(CyberReviewNotFound)
    def missing(error):
        return jsonify(error=str(error)), 404

    def assigned(utility, permission):
        if utility != UTILITY or permission not in g.grants.get(utility, ()):
            abort(403, "Utility or action is outside the explicit cyber-review scope")

    @app.get("/api/utilities/<utility>/security-alerts")
    def security_alerts(utility):
        assigned(utility, "view")
        if (set(request.args) != {"windowHours"} or len(request.args.getlist("windowHours")) != 1
                or request.args["windowHours"] not in ("24", "168", "720")):
            abort(400, "One 24, 168 or 720-hour security alert window is required")
        if alert_reader is None:
            from .security_alerts import SecurityAlerts
            source = SecurityAlerts(None, None)
        else:
            source = alert_reader
        return jsonify(source.read(utility, int(request.args["windowHours"])))

    def body(expected):
        if request.mimetype != "application/json":
            abort(415, "JSON case input required")
        value = json.loads(request.get_data().decode("utf-8"),
                           object_pairs_hook=unique_fields, parse_constant=invalid_constant)
        fields(value, expected)
        return value

    @app.get("/api/access")
    def access():
        return jsonify(actorId=g.actor, utilityId=UTILITY, permissions=list(g.grants[UTILITY]),
                       **({"coordinatorEnabled": True} if coordinator is not None else {}))

    @app.get("/api/utilities/<utility>/cases/<case_id>/coordination")
    def coordination(utility, case_id):
        assigned(utility, "coordinate-view")
        if coordinator is None:
            raise CyberReviewDenied("Response Coordinator is not enabled")
        return jsonify(coordinator.read(case_id))

    @app.post("/api/utilities/<utility>/cases/<case_id>/coordination/<action>")
    def coordinate(utility, case_id, action):
        assigned(utility, "coordinate-agent" if action == "generate-proposal" else
                 "coordinate-review" if action in ("review", "verify") else "coordinate")
        assigned(utility, "coordinate-view")
        if coordinator is None:
            raise CyberReviewDenied("Response Coordinator is not enabled")
        from .response_coordinator import ACTION_FIELDS
        if action not in ACTION_FIELDS:
            abort(400, "Unsupported Coordinator action")
        value = body("expectedRevision sourceSha256 note " + ACTION_FIELDS[action])
        return jsonify(coordinator.generate(case_id, g.actor, value) if action == "generate-proposal"
                       else coordinator.change(case_id, g.actor, action, value))

    @app.get("/api/utilities/<utility>/failed-signins")
    def failed_signins(utility):
        assigned(utility, "view")
        if impact is None or impact.failed_signins is None:
            return jsonify(utilityId=utility, sourceKind="hmi-failed-signins", enabled=False,
                           notificationsEnabled=False, cases=[])
        return jsonify(impact.failed_signins.status())

    @app.get("/api/utilities/<utility>/investigations")
    def investigations(utility):
        assigned(utility, "view")
        from .investigations import snapshot
        return jsonify(snapshot(workflow, impact))

    @app.post("/api/utilities/<utility>/failed-signins")
    def admit_failed_signins(utility):
        assigned(utility, "submit")
        value = body("windowStart windowEnd")
        if impact is None or impact.failed_signins is None:
            raise CyberReviewDenied("Audit-derived UC-01 admission is disabled")
        impact.failed_signins.admit(value["windowStart"], value["windowEnd"], actor=g.actor)
        return jsonify(impact.failed_signins.status()), 202

    def coach_action(utility, case_id, *, checklist=False):
        assigned(utility, "coach")
        value = body("expectedRevision coachingSha256" + (" step reviewed" if checklist else ""))
        if impact is None or impact.operator_coach is None:
            raise CyberReviewDenied("Operator Coach is not configured")
        return jsonify(impact.operator_coach.record_action(
            case_id, g.actor, value["expectedRevision"], value["coachingSha256"],
            **({"step": value["step"], "reviewed": value["reviewed"]} if checklist else {})))

    @app.post("/api/utilities/<utility>/cases/<case_id>/operator-coaching/acknowledgement")
    def coach_acknowledge(utility, case_id):
        return coach_action(utility, case_id)

    @app.post("/api/utilities/<utility>/cases/<case_id>/operator-coaching/checklist")
    def coach_checklist(utility, case_id):
        return coach_action(utility, case_id, checklist=True)

    @app.get("/api/utilities/<utility>/configuration/<int:version>")
    def configuration(utility, version):
        assigned(utility, "view")
        return jsonify(workflow.configuration(version))

    @app.get("/api/utilities/<utility>/cases/<case_id>")
    def read(utility, case_id):
        assigned(utility, "view")
        case = workflow.read(case_id)
        packet = case["versions"][-1]["packet"]
        try:
            reader = getattr(workflow.context, "read_case_display_context", None)
            if reader is None:
                raise CyberReviewDenied("Case display context reader is not configured")
            case["displayContext"] = reader(
                utility, case_id, packet["configurationVersion"], packet["assetIds"])
        except (RuntimeError, ValueError, TypeError, KeyError, OSError, AzureError) as error:
            app.logger.warning("Native case display context unavailable: %s", type(error).__name__)
            case["displayContext"] = {"utilityId": utility, "caseId": case_id,
                                      "status": "unavailable",
                                      "reason": "Reviewed Utility IQ context could not be read for this exact published version.",
                                      "errorType": type(error).__name__}
        return jsonify(case)

    @app.post("/api/utilities/<utility>/cases")
    def submit(utility):
        assigned(utility, "submit")
        value = body("expectedRevision report")
        return jsonify(workflow.submit(g.actor, value["expectedRevision"], value["report"]))

    @app.post("/api/utilities/<utility>/cases/<case_id>/review")
    def review(utility, case_id):
        assigned(utility, "review")
        value = body("expectedRevision packetSha256 decision note nativeSourceChecked")
        return jsonify(workflow.review(case_id, g.actor, value["expectedRevision"], value["packetSha256"],
                                        value["decision"], value["note"], value["nativeSourceChecked"],
                                        **({"allow_self_approval": True} if "review-own" in g.grants[utility] else {})))

    @app.get("/api/utilities/<utility>/cases/<case_id>/handoff")
    def handoff(utility, case_id):
        assigned(utility, "review")
        return jsonify(workflow.handoff(case_id))

    @app.get("/api/utilities/<utility>/cases/<case_id>/impact/<int:report_version>")
    def impact_status(utility, case_id, report_version):
        assigned(utility, "view")
        if impact is None:
            case = workflow.read(case_id)
            selected = next((item for item in case["versions"] if item["version"] == report_version), None)
            if selected is None:
                raise CyberReviewConflict("Requested report version does not exist")
            return jsonify(schemaVersion="1", utilityId=utility, caseId=case_id, reportVersion=report_version,
                           packetSha256=selected["packetSha256"], enabled=False, notificationsEnabled=False,
                           tasks=[], notifications=[], limitations=["Historical cyber-impact runtime is disabled."])
        return jsonify(impact.status(case_id, report_version))

    @app.post("/api/utilities/<utility>/cases/<case_id>/impact")
    def impact_dispatch(utility, case_id):
        assigned(utility, "review")
        value = body("expectedRevision reportVersion packetSha256")
        if impact is None:
            raise CyberReviewDenied("Historical cyber-impact dispatch is disabled")
        return jsonify(impact.dispatch(case_id, g.actor, value["expectedRevision"],
                                       value["reportVersion"], value["packetSha256"])), 202

    @app.get("/api/utilities/<utility>/cases/<case_id>/security-notification")
    def initial_status(utility, case_id):
        assigned(utility, "view")
        from .case_handoff import canonical_guid
        canonical_guid(case_id)
        if impact is None:
            return jsonify(utilityId=utility, caseId=case_id, enabled=False,
                           notificationsEnabled=False, securityIncident=None, notification=None)
        return jsonify(impact.initial_status(case_id))

    @app.post("/api/utilities/<utility>/cases/<case_id>/security-notification")
    def initial_notification(utility, case_id):
        assigned(utility, "submit")
        body("")
        if impact is None:
            raise CyberReviewDenied("Initial security notification dispatch is disabled")
        return jsonify(impact.initial_notification(case_id, g.actor)), 202

    return app
