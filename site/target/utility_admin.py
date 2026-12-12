"""Opt-in utility administration; draft persistence never activates runtime configuration."""
import json
import logging
import sqlite3

from flask import Flask, abort, g, jsonify, render_template, request
import jwt

from .case_handoff import unique_fields
from .evidence import invalid_constant, TENANT
from .evidence_api import EntraReader
from .utility_config import ConfigurationConflict, ConfigurationDenied, identifier
from .configuration_cosmos import ConfigurationUnavailable
from .authorization import assignment_principal

LOG = logging.getLogger(__name__)
PERMISSIONS = {"view", "edit", "approve", "publish", "approve-own-poc", "approve-own"}


def checked_assignments(assignments):
    if not isinstance(assignments, dict) or not assignments:
        raise ValueError("Explicit server-side utility administrator assignments are required")
    result = {}
    for actor, utilities in assignments.items():
        assignment_principal(actor)
        if not isinstance(utilities, dict) or not utilities:
            raise ValueError("Canonical actor and explicit utility grants required")
        result[actor] = {}
        for utility, permissions in utilities.items():
            identifier(utility)
            if (not isinstance(permissions, list) or not permissions
                    or not all(isinstance(item, str) and item in PERMISSIONS for item in permissions)
                    or len(set(permissions)) != len(permissions) or "view" not in permissions):
                raise ValueError("Explicit supported per-utility permissions required")
            if "approve-own-poc" in permissions and not {"edit", "approve", "publish"} <= set(permissions):
                raise ValueError("POC self-approval requires explicit editing, approval and publication grants")
            if "approve-own" in permissions and "approve" not in permissions:
                raise ValueError("Self-approval requires explicit approval authority")
            result[actor][utility] = tuple(permissions)
    return result


def create_admin_app(settings, store, assignments, reader=None, *, cloud_drafts=False,
                     cloud_publication=False, base_path="", cyber_review_enabled=False):
    """Opt-in administration; publication is explicit and never activates runtime."""
    if cloud_publication and (not cloud_drafts or not getattr(store, "publication_enabled", False)):
        raise ValueError("Cloud publication requires an explicitly enabled cloud store")
    grants = checked_assignments(assignments)
    reader = reader or EntraReader(settings)
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 65536
    publication_scope = ("cloud-configuration" if cloud_publication else
                         "cloud-draft" if cloud_drafts else "local-development")
    drafts_only = cloud_drafts and not cloud_publication

    def present(value):
        return {**value, "viewerIsDraftAuthor": value["draftAuthor"] == g.actor}

    @app.before_request
    def boundary():
        secure = (request.headers.get("X-Forwarded-Proto") == "https"
                  if settings.hosting_mode == "container-apps" else request.is_secure)
        if not secure or request.host != settings.origin.removeprefix("https://"):
            abort(403, "Reviewed private HTTPS origin required")
        if request.headers.get("Origin") not in (None, settings.origin):
            abort(403, "Same-origin request required")
        if request.method not in ("GET", "HEAD", "POST"):
            abort(405)
        if request.method == "POST" and request.headers.get("Origin") != settings.origin:
            abort(403, "Explicit same-origin header required for configuration changes")
        if request.path.startswith("/api/"):
            token = request.headers.get("Authorization", "")
            try:
                bearer = token[7:] if token.startswith("Bearer ") else ""
                if any(key.startswith("role:") for key in grants):
                    g.actor, g.grants = reader.assigned_identity(bearer, grants)
                else:
                    g.actor = reader.identity(bearer, scope="Configuration.Manage", role="Configuration.Administrator")
                    g.grants = grants.get(g.actor, {})
            except jwt.PyJWKClientConnectionError:
                LOG.exception("Configuration identity service unavailable")
                abort(503, "Identity verification unavailable")
            except (jwt.InvalidTokenError, jwt.PyJWKClientError, ValueError, KeyError, TypeError):
                LOG.warning("Configuration access denied; token not logged")
                abort(401, "Delegated configuration administrator token required")
            if not g.grants:
                abort(403, "No server-side configuration assignment")

    @app.after_request
    def security_headers(response):
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self' https://login.microsoftonline.com; img-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        })
        return response

    def denied(error):
        return jsonify(error=error.description), error.code

    for code in (400, 401, 403, 404, 405, 409, 413, 415, 503):
        app.register_error_handler(code, denied)

    @app.errorhandler(ConfigurationUnavailable)
    @app.errorhandler(sqlite3.Error)
    def unavailable(error):
        LOG.exception("Configuration storage failure")
        return jsonify(error="Configuration storage unavailable; reload before retrying"), 503

    def assigned(utility, permission):
        if permission not in g.grants.get(utility, ()):
            abort(403, "Utility or action is outside the assigned scope")

    @app.get("/")
    def index():
        from .evidence import METRICS
        from .registers import MAP, SCALE
        from .utility_impact import TAG_TYPES
        return render_template("utility_admin.html", admin_base=base_path, cloud_drafts=cloud_drafts,
                               cloud_publication=cloud_publication,
                               monitoring_supported=getattr(store, "monitoring_supported", False),
                               cyber_review_enabled=cyber_review_enabled,
                               poc_self_approval=cloud_publication and any(
                                   "approve-own-poc" in permissions
                                   for utilities in grants.values() for permissions in utilities.values()),
                               role_self_approval=cloud_publication and any(
                                   "approve-own" in permissions
                                   for utilities in grants.values() for permissions in utilities.values()),
                               context_tags=[(tag, kind, MAP[tag], METRICS[tag][0], SCALE)
                                             for tag, kind in TAG_TYPES.items()])

    @app.get("/admin-config")
    def config():
        return jsonify(tenantId=TENANT, clientId=settings.client_id, origin=settings.origin,
                       scope=f"api://{settings.audience}/Configuration.Manage",
                       publicationScope=publication_scope, runtimeActivation="not-connected",
                       cyberReviewEnabled=cyber_review_enabled,
                       combinedContextPublication=cloud_publication,
                       basePath=base_path, redirectUri=settings.origin + base_path + "/",
                       actions=["create", "save"] if drafts_only else ["create", "save", "restore", "approve", "publish"])

    @app.get("/api/configuration/utilities")
    def utilities():
        return jsonify(utilities=[
            {"utilityId": utility, "permissions": list(permissions)}
            for utility, permissions in sorted(g.grants.items())
        ], runtimeActivation="not-connected")

    @app.get("/api/configuration/utilities/<utility>")
    def detail(utility):
        assigned(utility, "view")
        try:
            return jsonify(present(store.read(utility)))
        except KeyError:
            abort(404, "Utility is assigned but not registered")

    @app.get("/api/configuration/utilities/<utility>/versions/<int:selected_version>")
    def selected_version(utility, selected_version):
        assigned(utility, "view")
        if drafts_only:
            abort(405, "Cloud slice supports inactive drafts only; publication is disabled")
        if not 1 <= selected_version <= 2_147_483_647:
            abort(400, "Invalid published version")
        try:
            return jsonify(utilityId=utility, version=selected_version,
                           configuration=store.read_version(utility, selected_version),
                           publicationScope=publication_scope)
        except KeyError:
            abort(404, "Published development version does not exist")

    @app.post("/api/configuration/utilities/<utility>/<action>")
    def change(utility, action):
        permissions = {"create": "edit", "save": "edit", "restore": "edit",
                       "approve": "approve", "publish": "publish"}
        if action not in permissions:
            abort(404, "Unsupported configuration action")
        assigned(utility, permissions[action])
        if drafts_only and action not in ("create", "save"):
            abort(405, "Cloud slice supports inactive drafts only; publication is disabled")
        if request.args:
            abort(400, "Configuration mutations do not accept query parameters")
        if request.mimetype != "application/json":
            abort(415, "JSON configuration required")
        try:
            body = json.loads(request.get_data().decode("utf-8"),
                              object_pairs_hook=unique_fields, parse_constant=invalid_constant)
            expected = {"expectedRevision", "configuration"} if action in ("create", "save", "restore") else {"expectedRevision"}
            combined_review = action == "approve" and isinstance(body, dict) and "contextReviewed" in body
            if combined_review:
                expected.add("contextReviewed")
                if not cloud_publication or body["contextReviewed"] is not True:
                    raise ValueError("Explicit cloud plant-context review is required")
            if not isinstance(body, dict) or set(body) != expected:
                raise ValueError("Explicit expected revision and exact action fields required")
            result = store.change(utility, g.actor, action, body["expectedRevision"], body.get("configuration"),
                                  **({"context_reviewed": True} if combined_review else {}),
                                  **({"allow_poc_self_approval": True}
                                     if cloud_publication and action == "approve"
                                     and "approve-own-poc" in g.grants[utility] else {}),
                                  **({"allow_self_approval": True}
                                     if cloud_publication and action == "approve"
                                     and "approve-own" in g.grants[utility] else {}))
        except ConfigurationConflict as error:
            LOG.warning("Configuration revision/approval conflict")
            abort(409, str(error))
        except ConfigurationDenied as error:
            LOG.warning("Configuration approval denied")
            abort(403, str(error))
        except KeyError:
            abort(404, "Utility configuration is not registered")
        except (ValueError, TypeError, UnicodeError) as error:
            LOG.warning("Rejected configuration input; content not logged")
            abort(400, "Invalid configuration: " + str(error))
        return jsonify(present(result))

    return app
