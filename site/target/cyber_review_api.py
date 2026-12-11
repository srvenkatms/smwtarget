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


def create_cyber_review_app(settings, workflow, assignments, reader=None):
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
        if request.args:
            abort(400, "Case review does not accept query parameters")
        token = request.headers.get("Authorization", "")
        try:
            g.actor = reader.identity(token[7:] if token.startswith("Bearer ") else "",
                                      scope="Configuration.Manage", role="Configuration.Administrator")
        except jwt.PyJWKClientConnectionError:
            LOG.exception("Cyber-review identity service unavailable")
            abort(503, "Identity verification unavailable")
        except (jwt.InvalidTokenError, jwt.PyJWKClientError, ValueError, KeyError, TypeError):
            LOG.warning("Cyber-review authentication denied; claims not logged")
            abort(401, "Delegated administrator scope and role required")
        if g.actor not in grants:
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
        if utility != UTILITY or permission not in grants[g.actor].get(utility, ()):
            abort(403, "Utility or action is outside the explicit cyber-review scope")

    def body(expected):
        if request.mimetype != "application/json":
            abort(415, "JSON case input required")
        value = json.loads(request.get_data().decode("utf-8"),
                           object_pairs_hook=unique_fields, parse_constant=invalid_constant)
        fields(value, expected)
        return value

    @app.get("/api/access")
    def access():
        return jsonify(actorId=g.actor, utilityId=UTILITY, permissions=list(grants[g.actor][UTILITY]))

    @app.get("/api/utilities/<utility>/configuration/<int:version>")
    def configuration(utility, version):
        assigned(utility, "view")
        return jsonify(workflow.configuration(version))

    @app.get("/api/utilities/<utility>/cases/<case_id>")
    def read(utility, case_id):
        assigned(utility, "view")
        return jsonify(workflow.read(case_id))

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
                                        value["decision"], value["note"], value["nativeSourceChecked"]))

    @app.get("/api/utilities/<utility>/cases/<case_id>/handoff")
    def handoff(utility, case_id):
        assigned(utility, "review")
        return jsonify(workflow.handoff(case_id))

    return app
