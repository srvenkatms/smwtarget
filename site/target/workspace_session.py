"""One bounded server-side WaterGuard session; API authorization remains independent."""
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit
import uuid

from flask import abort, jsonify, redirect, request
import msal
from requests.exceptions import RequestException
from werkzeug.wrappers import Request, Response

from .evidence import TENANT
from .utility_scope import ADMITTED_UTILITIES

LOG = logging.getLogger(__name__)
COOKIE = "__Host-waterguard-session"
LOGIN_COOKIE = "__Host-waterguard-login"
OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}")
VIEWS = {"dashboard", "signals", "evidence", "process", "security", "iq", "knowledge", "case",
         "investigations", "security-review", "main-content"}


class SessionUnavailable(RuntimeError):
    pass


class SessionConflict(SessionUnavailable):
    pass


def return_path(value):
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//")
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)):
        raise ValueError("One relative workspace path without raw whitespace or control characters is required")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or parsed.path not in (
            "/", "/administration/", "/administration/simulation", "/utilities/utility-sync/", "/cases/"):
        raise ValueError("Only a WaterGuard workspace return path is permitted")
    query = parse_qs(parsed.query, keep_blank_values=True)
    if parsed.query:
        run = query.get("runId", [])
        if parsed.path == "/cases/":
            if (set(query) not in ({"utilityId"}, {"utilityId", "source", "caseId"})
                    or any(len(values) != 1 for values in query.values())
                    or query["utilityId"][0] not in ADMITTED_UTILITIES):
                raise ValueError("One admitted case utility and optional exact source/case are required")
            if "source" in query and (
                    query["source"][0] not in ("monitoring", "native-report", "hmi-failed-signins")
                    or str(uuid.UUID(query["caseId"][0])) != query["caseId"][0]
                    or query["utilityId"][0] != "utility-demo-001" and query["source"][0] != "monitoring"):
                raise ValueError("Case identity must match an admitted utility/source")
        elif parsed.path == "/administration/simulation":
            utilities = query.get("utilityId", [])
            if set(query) != {"utilityId"} or len(utilities) != 1 or utilities[0] not in ADMITTED_UTILITIES:
                raise ValueError("Only an explicitly admitted utility selection is permitted")
        elif (parsed.path not in ("/", "/utilities/utility-sync/") or set(query) != {"runId"} or len(run) != 1
              or str(uuid.UUID(run[0])) != run[0]):
            raise ValueError("Only a canonical synthetic run filter is permitted")
    fragment = parsed.fragment
    if parsed.path in ("/", "/utilities/utility-sync/"):
        if fragment and fragment not in (VIEWS if parsed.path == "/" else {"dashboard", "signals", "evidence"}):
            raise ValueError("Unsupported dashboard view")
    elif parsed.path in ("/administration/simulation", "/cases/") and fragment:
        raise ValueError("This workspace return does not accept a fragment")
    elif fragment and not (
            re.fullmatch(r"[a-z][a-z-]{0,40}", fragment)
            or re.fullmatch(r"monitoring-followup/utility-demo-001/[a-f0-9-]{36}", fragment)):
        raise ValueError("Unsupported administration view")
    return parsed.path + ("?" + urlencode(query, doseq=True) if query else "") + ("#" + fragment if fragment else "")


class WorkspaceSession:
    def __init__(self, settings, store, client_secret, *, clock=time.time, client_factory=None):
        if not isinstance(client_secret, str) or not client_secret.strip():
            raise ValueError("Shared sign-in requires an external confidential-client credential")
        self.settings, self.store, self.clock = settings, store, clock
        self.scopes = [f"api://{settings.audience}/Evidence.Read",
                       f"api://{settings.audience}/Configuration.Manage"]
        self.client_factory = client_factory or (lambda: msal.ConfidentialClientApplication(
            settings.client_id, authority=f"https://login.microsoftonline.com/{TENANT}",
            client_credential=client_secret, exclude_scopes=["offline_access"], timeout=20))

    @staticmethod
    def key(opaque):
        return hashlib.sha256(opaque.encode("ascii")).hexdigest()

    def record(self, opaque, kind):
        if not isinstance(opaque, str) or not OPAQUE.fullmatch(opaque):
            return None
        record = self.store.read(self.key(opaque))
        if record is None:
            return None
        if (not isinstance(record, dict) or type(record.get("expiresAt")) not in (int, float)
                or not math.isfinite(record["expiresAt"])):
            raise SessionUnavailable("Invalid persisted session record")
        if record.get("kind") != kind or record["expiresAt"] <= self.clock():
            return None
        if kind == "session":
            if (not isinstance(record.get("accessToken"), str) or not record["accessToken"]
                    or len(record["accessToken"]) > 16384
                    or not isinstance(record.get("csrf"), str) or not OPAQUE.fullmatch(record["csrf"])):
                raise SessionUnavailable("Invalid persisted session credentials")
            # A primary conditional patch fences stale reads without competing with other readers' ETags.
            return self.store.confirm(record, self.clock())
        if kind == "login" and (
                not isinstance(record.get("flow"), dict) or not isinstance(record["flow"].get("state"), str)
                or not isinstance(record.get("returnTo"), str)):
            raise SessionUnavailable("Invalid persisted login transaction")
        return record

    def create(self, kind, seconds, **content):
        opaque = secrets.token_urlsafe(32)
        self.store.create({"id": self.key(opaque), "kind": kind, "partition": "waterguard",
                           "expiresAt": self.clock() + seconds, "ttl": seconds, **content})
        return opaque

    def revoke_cookie(self, opaque, csrf=None, *, login=False):
        if isinstance(opaque, str) and OPAQUE.fullmatch(opaque):
            self.store.revoke(self.key(opaque), csrf, login=login)

    def transition(self, record, kind, seconds, **content):
        return self.store.replace(record, {
            "id": record["id"], "partition": "waterguard", "kind": kind,
            "expiresAt": self.clock() + seconds, "ttl": seconds, **content})

    def csrf(self, record, candidate):
        return (isinstance(candidate, str) and isinstance(record.get("csrf"), str)
                and hmac.compare_digest(record["csrf"], candidate))

    def secure(self, environ):
        received = Request(environ)
        https = (received.headers.get("X-Forwarded-Proto") == "https"
                 if self.settings.hosting_mode == "container-apps" else received.is_secure)
        return https and received.host == self.settings.origin.removeprefix("https://")

    def install(self, app):
        app.config["WORKSPACE_SESSION_ENABLED"] = True

        @app.get("/auth/login")
        def workspace_login():
            if not self.secure(request.environ):
                abort(403)
            try:
                if set(request.args) - {"returnTo"} or len(request.args.getlist("returnTo")) > 1:
                    raise ValueError("Only one workspace return destination is permitted")
                target = return_path(request.args.get("returnTo", "/"))
            except ValueError:
                abort(400, "Invalid workspace return destination")
            flow = self.client_factory().initiate_auth_code_flow(
                self.scopes, redirect_uri=self.settings.origin + "/auth/callback", response_mode="query")
            if not isinstance(flow.get("auth_uri"), str):
                raise SessionUnavailable("Identity authorization is unavailable")
            opaque = self.create("login", 600, flow=flow, returnTo=target)
            response = redirect(flow["auth_uri"], code=303)
            response.set_cookie(LOGIN_COOKIE, opaque, secure=True, httponly=True,
                                samesite="Lax", max_age=600, path="/")
            return response

        @app.get("/auth/callback")
        def workspace_callback():
            if not self.secure(request.environ):
                abort(403)
            pending = self.record(request.cookies.get(LOGIN_COOKIE), "login")
            if not pending or not hmac.compare_digest(
                    pending["flow"]["state"], request.args.get("state", "")):
                abort(400, "Sign-in transaction expired or mismatched; start WaterGuard sign-in again")
            pending = self.transition(pending, "exchanging", max(1, int(pending["expiresAt"] - self.clock())),
                                      flow=pending["flow"], returnTo=pending["returnTo"])
            try:
                result = self.client_factory().acquire_token_by_auth_code_flow(
                    pending["flow"], request.args.to_dict())
            except ValueError:
                abort(400, "Identity callback was rejected")
            lifetime = result.get("expires_in")
            if (not isinstance(result.get("access_token"), str) or not result["access_token"]
                    or len(result["access_token"]) > 16384 or result.get("token_type") != "Bearer"
                    or type(lifetime) not in (int, float) or not 0 < lifetime <= 86400):
                abort(401, "WaterGuard sign-in failed; check approved application registration and consent")
            self.revoke_cookie(request.cookies.get(COOKIE), login=True)
            self.transition(pending, "session", max(1, int(min(lifetime, 3600))),
                            accessToken=result["access_token"], csrf=secrets.token_urlsafe(32))
            opaque = request.cookies[LOGIN_COOKIE]
            response = redirect(return_path(pending["returnTo"]), code=303)
            response.set_cookie(COOKIE, opaque, secure=True, httponly=True, samesite="Lax",
                                max_age=max(1, int(min(lifetime, 3600))), path="/")
            response.delete_cookie(LOGIN_COOKIE, secure=True, httponly=True, samesite="Lax", path="/")
            return response

        @app.get("/auth/session")
        def workspace_status():
            if not self.secure(request.environ) or request.args:
                abort(403)
            current = self.record(request.cookies.get(COOKIE), "session")
            if current is None:
                return jsonify(authenticated=False)
            return jsonify(authenticated=True, expiresAt=int(current["expiresAt"] * 1000),
                           csrfToken=current["csrf"])

        @app.post("/auth/logout")
        def workspace_logout():
            if not self.secure(request.environ) or request.headers.get("Origin") != self.settings.origin:
                abort(403)
            try:
                self.revoke_cookie(request.cookies.get(COOKIE), request.headers.get("X-WaterGuard-CSRF"))
                if request.cookies.get(LOGIN_COOKIE) != request.cookies.get(COOKIE):
                    self.revoke_cookie(request.cookies.get(LOGIN_COOKIE), login=True)
            except SessionConflict:
                abort(403, "WaterGuard CSRF verification required")
            response = jsonify(authenticated=False, microsoftSession="unchanged")
            for name in (COOKIE, LOGIN_COOKIE):
                response.delete_cookie(name, secure=True, httponly=True, samesite="Lax", path="/")
            return response

        @app.errorhandler(RequestException)
        @app.errorhandler(SessionUnavailable)
        def session_unavailable(error):
            LOG.error("WaterGuard session persistence/identity service unavailable")
            return jsonify(error="WaterGuard sign-in service unavailable; access is not restored"), 503

        original = app.wsgi_app

        def middleware(environ, start_response):
            incoming = Request(environ)
            if incoming.path.startswith(("/api/", "/administration/api/", "/cyber-review/api/")):
                if not self.secure(environ):
                    return Response(json.dumps({"error": "Reviewed HTTPS origin required"}), status=403, mimetype="application/json",
                                    headers={"Cache-Control": "no-store"})(environ, start_response)
                try:
                    current = self.record(incoming.cookies.get(COOKIE), "session")
                    if current is not None:
                        if incoming.method not in ("GET", "HEAD") and (
                                incoming.headers.get("Origin") != self.settings.origin
                                or not self.csrf(current, incoming.headers.get("X-WaterGuard-CSRF"))):
                            return Response(json.dumps({"error": "WaterGuard CSRF verification required"}), status=403, mimetype="application/json",
                                            headers={"Cache-Control": "no-store"})(environ, start_response)
                        if not incoming.headers.get("Authorization"):
                            environ["HTTP_AUTHORIZATION"] = "Bearer " + current["accessToken"]
                except SessionUnavailable:
                    LOG.error("WaterGuard API session read unavailable")
                    return Response(json.dumps({"error": "WaterGuard session unavailable"}), status=503, mimetype="application/json",
                                    headers={"Cache-Control": "no-store"})(environ, start_response)
            return original(environ, start_response)
        app.wsgi_app = middleware


def install_from_environment(app, admin, settings, endpoint, credential, environ):
    configured = environ.get("EVIDENCE_WORKSPACE_SESSION", "false")
    if configured not in ("true", "false"):
        raise ValueError("Explicit true/false shared workspace session flag required")
    if configured == "true":
        from .workspace_session_store import PrivateSessionStore
        session = WorkspaceSession(settings, PrivateSessionStore(endpoint, credential),
                                   environ.get("EVIDENCE_WORKSPACE_CLIENT_SECRET"))
        session.install(app)
        if admin is not None:
            admin.config["WORKSPACE_SESSION_ENABLED"] = True
