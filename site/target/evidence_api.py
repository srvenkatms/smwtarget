"""Private read-only portal. No HMI sessions, PLC client, writes or agent invocations."""
import json
import logging
import os
import uuid

from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from flask import Flask, abort, jsonify, render_template, request
import jwt
from jwt import PyJWKClient

from .evidence import PortalSettings, TENANT, UTILITY, bounded_minutes
from .evidence_query import MonitorEvidence

LOG = logging.getLogger(__name__)
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
JWKS = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"


class EntraReader:
    def __init__(self, settings):
        self.settings = settings
        self.keys = PyJWKClient(JWKS, timeout=10)

    def authorize(self, token):
        if not token or len(token) > 16384:
            raise jwt.InvalidTokenError("Missing or oversized access token")
        key = self.keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=self.settings.audience,
                            issuer=ISSUER, options={"require": ["exp", "iat", "nbf", "iss", "aud", "tid", "oid"]})
        if (claims["tid"] != TENANT or claims.get("azp") != self.settings.client_id
                or claims.get("ver") != "2.0" or claims.get("idtyp") == "app"
                or not isinstance(claims.get("oid"), str) or not isinstance(claims.get("scp"), str)
                or "Evidence.Read" not in claims.get("scp", "").split()
                or not isinstance(claims.get("roles"), list) or "Evidence.Reader" not in claims["roles"]):
            raise jwt.InvalidTokenError("Delegated reader role/scope required")
        actor = str(uuid.UUID(claims["oid"]))
        if actor not in self.settings.readers:
            raise jwt.InvalidTokenError("No server-side utility assignment")
        return tuple(self.settings.readers[actor])


def create_app(settings, provider, reader=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 1024
    reader = reader or EntraReader(settings)

    @app.before_request
    def boundary():
        # ACA overwrites this header; this mode requires isolated ACA HTTP ingress.
        secure = (request.headers.get("X-Forwarded-Proto") == "https"
                  if settings.hosting_mode == "container-apps" else request.is_secure)
        if not secure or request.host != settings.origin.removeprefix("https://"):
            abort(403, "Reviewed private HTTPS origin required")
        if request.method not in ("GET", "HEAD"):
            abort(405)
        if request.path.startswith("/api/"):
            header = request.headers.get("Authorization", "")
            token = header[7:] if header.startswith("Bearer ") else ""
            try:
                utilities = reader.authorize(token)
            except jwt.PyJWKClientConnectionError:
                LOG.exception("Entra signing-key service unavailable")
                abort(503, "Identity verification unavailable")
            except (jwt.InvalidTokenError, jwt.PyJWKClientError, ValueError, KeyError, TypeError):
                LOG.warning("Evidence access denied; token and personal claims not logged")
                abort(401, "Authorized Target reader access token required")
            if UTILITY not in utilities:
                abort(403)

    @app.after_request
    def security_headers(result):
        result.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                                      "connect-src 'self' https://login.microsoftonline.com; "
                                      "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        })
        return result

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(503)
    def explicit_error(error):
        return jsonify(error=error.description), error.code

    @app.get("/")
    def index():
        return render_template("evidence.html")

    @app.get("/portal-config")
    def config():
        return jsonify(tenantId=TENANT, clientId=settings.client_id, origin=settings.origin,
                       scope=f"api://{settings.audience}/Evidence.Read")

    @app.get("/api/utilities/<utility>/evidence")
    def evidence(utility):
        if utility != UTILITY:
            abort(403, "Utility is outside assigned scope")
        if set(request.args) - {"windowMinutes"} or any(len(request.args.getlist(key)) != 1 for key in request.args):
            abort(400, "Only one bounded windowMinutes parameter is accepted")
        try:
            minutes = bounded_minutes(request.args.get("windowMinutes", "15"))
        except ValueError as error:
            LOG.warning("Rejected out-of-contract evidence query")
            abort(400, str(error))
        try:
            body = provider.snapshot(minutes)
        except AzureError:
            LOG.exception("Managed identity/cloud evidence unavailable")
            abort(503, "Cloud evidence authorization unavailable; no credential fallback")
        return jsonify(body), 503 if body["sourceErrors"] else 200

    return app


def from_environment():
    settings = PortalSettings(
        audience=os.environ["EVIDENCE_API_AUDIENCE"], client_id=os.environ["EVIDENCE_SPA_CLIENT_ID"],
        workspace=os.environ["EVIDENCE_WORKSPACE_ID"], origin=os.environ["EVIDENCE_PORTAL_ORIGIN"],
        readers=json.loads(os.environ["EVIDENCE_READERS"]),
        hosting_mode=os.environ.get("EVIDENCE_HOSTING_MODE", "direct-tls"),
    )
    provider = MonitorEvidence(settings.workspace, ManagedIdentityCredential())
    return create_app(settings, provider)
