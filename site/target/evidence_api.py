"""Private evidence, stateless drafts and read-only monitoring signals."""
from datetime import datetime, timezone
import json
import logging
import os
import re
from pathlib import Path
import uuid
import zipfile
from xml.etree.ElementTree import ParseError

from azure.core.exceptions import AzureError
from azure.identity import ManagedIdentityCredential
from flask import Flask, abort, g, jsonify, render_template, request
import jwt
from jwt import PyJWKClient
from defusedxml.common import DefusedXmlException

from .case_handoff import SelectionUnavailable, prepare_selection, selected_case_input, unique_fields, validate_selection
from .evidence import PortalSettings, TENANT, UTILITY, bounded_minutes, invalid_constant
from .evidence_query import MonitorEvidence, SourceUnavailable
from .iq import AssetNotFound, ContextUnavailable, CosmosContext, UtilityIQ, asset_identifier, context_version
from .iq_transport import PrivateContextContainer
from .utility_impact import build_impact_draft, checked_context, read_input
from . import knowledge
from .authorization import APPLICATION_ROLES, assigned_permissions
from .utility_scope import UTILITY_SYNC

LOG = logging.getLogger(__name__)
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
JWKS = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"


class EntraReader:
    def __init__(self, settings):
        self.settings = settings
        self.keys = PyJWKClient(JWKS, timeout=10)

    def claims(self, token, scope, role):
        if not token or len(token) > 16384:
            raise jwt.InvalidTokenError("Missing or oversized access token")
        key = self.keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=self.settings.audience,
                            issuer=ISSUER, options={"require": ["exp", "iat", "nbf", "iss", "aud", "tid", "oid"]})
        if (claims["tid"] != TENANT or claims.get("azp") != self.settings.client_id
                or claims.get("ver") != "2.0" or claims.get("idtyp") == "app"
                or not isinstance(claims.get("oid"), str) or not isinstance(claims.get("scp"), str)
                or scope not in claims.get("scp", "").split()
                or not isinstance(claims.get("roles"), list)
                or not all(isinstance(item, str) for item in claims["roles"])
                or not any(item in claims["roles"] for item in ((role,) if isinstance(role, str) else role))):
            raise jwt.InvalidTokenError("Required delegated role/scope missing")
        return claims

    def identity(self, token, scope="Evidence.Read", role="Evidence.Reader"):
        claims = self.claims(token, scope, role)
        return str(uuid.UUID(claims["oid"]))

    def assigned_identity(self, token, assignments):
        claims = self.claims(token, "Configuration.Manage", ("Configuration.Administrator", *APPLICATION_ROLES))
        actor = str(uuid.UUID(claims["oid"]))
        return actor, assigned_permissions(actor, claims["roles"], assignments)

    def authorize(self, token):
        claims = self.claims(token, "Evidence.Read", "Evidence.Reader")
        actor = str(uuid.UUID(claims["oid"]))
        principals = (actor, *(f"role:{role}" for role in APPLICATION_ROLES if role in claims["roles"]))
        utilities = tuple(dict.fromkeys(
            utility for principal in principals for utility in self.settings.readers.get(principal, ())))
        if not utilities:
            raise jwt.InvalidTokenError("No server-side utility assignment")
        return utilities


def create_app(settings, provider, reader=None, context_loader=None, iq_provider=None, monitoring_provider=None,
               monitoring_runtime=None, iq_read_provider=None, utility_sync_services=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 32768
    reader = reader or EntraReader(settings)
    app.config["MONITORING_CONTEXT_PROVIDER"] = monitoring_provider
    app.config["MONITORING_RUNTIME"] = monitoring_runtime
    app.config["IQ_READ_PROVIDER"] = iq_read_provider
    app.config["UTILITY_SYNC_SERVICES"] = utility_sync_services

    @app.before_request
    def boundary():
        # ACA overwrites this header; this mode requires isolated ACA HTTP ingress.
        secure = (request.headers.get("X-Forwarded-Proto") == "https"
                  if settings.hosting_mode == "container-apps" else request.is_secure)
        if not secure or request.host != settings.origin.removeprefix("https://"):
            abort(403, "Reviewed private HTTPS origin required")
        if request.method not in ("GET", "HEAD") and not (
                request.method == "POST" and request.endpoint in ("case_draft", "knowledge_extract", "workspace_logout")):
            abort(405)
        if request.endpoint == "knowledge_extract":
            request.max_content_length = 160 * 1024
        if request.headers.get("Origin") not in (None, settings.origin):
            abort(403, "Same-origin request required")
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
            g.reader_utilities = utilities
            if request.view_args and request.view_args.get("utility", UTILITY) not in utilities:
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
    @app.errorhandler(409)
    @app.errorhandler(413)
    @app.errorhandler(415)
    @app.errorhandler(503)
    def explicit_error(error):
        return jsonify(error=error.description), error.code

    @app.get("/")
    def index():
        return render_template("evidence.html",
                               role_self_approval=app.config.get("CYBER_REVIEW_SELF_APPROVAL", False))

    @app.get("/utilities/utility-sync/")
    def utility_sync_page():
        return render_template("utility_sync.html")

    @app.get("/cases/")
    def cases_page():
        return render_template("cases.html",
                               role_self_approval=app.config.get("CYBER_REVIEW_SELF_APPROVAL", False))

    @app.get("/api/utilities")
    def assigned_utilities():
        return jsonify(utilities=[
            {"utilityId": utility, "displayName": "Utility-Sync" if utility == UTILITY_SYNC else utility}
            for utility in g.reader_utilities if utility in (UTILITY, UTILITY_SYNC)])

    @app.get("/portal-config")
    def config():
        value = dict(tenantId=TENANT, clientId=settings.client_id, origin=settings.origin, workspaceId=settings.workspace,
                     authMode="server-session" if app.config.get("WORKSPACE_SESSION_ENABLED") else "browser-pkce",
                     scope=f"api://{settings.audience}/Evidence.Read")
        if app.config.get("CYBER_REVIEW_ENABLED"):
            value["investigations"] = {"scope": f"api://{settings.audience}/Configuration.Manage"}
        return jsonify(value)

    def scoped_source(utility, key):
        if utility == UTILITY:
            return {"evidence": provider, "monitoring": app.config["MONITORING_RUNTIME"],
                    "iq": app.config["IQ_READ_PROVIDER"], "context": app.config["MONITORING_CONTEXT_PROVIDER"]}[key]
        if utility != UTILITY_SYNC:
            abort(403, "Utility is outside admitted evidence scope")
        sources = app.config["UTILITY_SYNC_SERVICES"]
        if sources is None:
            abort(503, "Utility-Sync is not initialized/activated; no demo-state fallback")
        return sources[key]

    def query_snapshot(minutes, run_id=None, *, utility=UTILITY):
        source = scoped_source(utility, "evidence")
        try:
            body = source.synthetic_snapshot(run_id, minutes) if run_id is not None else source.snapshot(minutes)
            if (body["utilityId"] != utility or any(row["utilityId"] != utility for row in body["records"])
                    or run_id is not None and (body["syntheticRunId"] != run_id or body["synthetic"] is not True)):
                raise ValueError("Evidence differs from the authorized utility/run request")
            return body
        except (AzureError, SourceUnavailable, ValueError, TypeError, KeyError):
            LOG.exception("Managed identity/cloud evidence unavailable")
            abort(503, "Cloud evidence authorization unavailable; no credential fallback")

    def selected_run():
        from .case_handoff import canonical_guid
        value = request.args.get("runId")
        if value is not None:
            try:
                canonical_guid(value)
            except (ValueError, TypeError):
                abort(400, "One canonical synthetic runId is required")
        return value

    @app.get("/api/utilities/<utility>/evidence")
    def evidence(utility):
        if set(request.args) - {"windowMinutes", "runId"} or any(len(request.args.getlist(key)) != 1 for key in request.args):
            abort(400, "Only one bounded windowMinutes and optional synthetic runId are accepted")
        try:
            minutes = bounded_minutes(request.args.get("windowMinutes", "15"))
        except ValueError as error:
            LOG.warning("Rejected out-of-contract evidence query")
            abort(400, str(error))
        body = query_snapshot(minutes, selected_run(), utility=utility)
        return jsonify(body), 503 if body["sourceErrors"] else 200

    @app.get("/api/utilities/<utility>/signals")
    def signals(utility):
        if set(request.args) - {"windowMinutes", "runId"} or any(len(request.args.getlist(key)) != 1 for key in request.args):
            abort(400, "Only one bounded windowMinutes and optional synthetic runId are accepted")
        try:
            minutes = bounded_minutes(request.args.get("windowMinutes", "15"))
            if minutes not in (15, 30, 60):
                raise ValueError("Signals supports only the last 15, 30 or 60 minutes")
        except ValueError as error:
            abort(400, str(error))
        run_id = selected_run()
        source = scoped_source(utility, "monitoring")
        if source is None:
            abort(503, "Monitoring is not configured. No automated assessment or notification is running.")
        try:
            body = source.signals(utility, minutes)
            if body["utilityId"] != utility or body["windowMinutes"] != minutes:
                raise ValueError("Signals differ from the authorized request")
            if run_id is not None:
                snapshot = query_snapshot(minutes, run_id, utility=utility)
                identifiers = {record["eventId"] for record in snapshot["records"] if record["kind"] == "process"}
                body["concerns"] = [concern for concern in body["concerns"] if any(
                    reference["provenance"]["workspaceId"] == settings.workspace
                    and reference["provenance"]["table"] == "TargetEvidence_CL"
                    and reference["provenance"]["recordId"] in identifiers
                    for reference in concern["evidence"])]
                body.update(syntheticRunId=run_id, synthetic=True, securityFindings=[])
                body["runAssessment"] = {
                    "status": "persisted-concern" if body["concerns"] else "not-evaluated",
                    "reason": ("Saved preliminary concerns cite this run; not proof of cyber causation."
                               if body["concerns"] else
                               "No persisted concern cites this run in the selected window; this is not a no-concern verdict.")}
                body["correlation"] = ("Persisted concerns citing exact process EventIds of this synthetic run. "
                                       "A concern can include other inputs. No match is not a no-concern evaluation; "
                                       "only the selected time window is searched.")
                if utility == UTILITY_SYNC and identifiers:
                    assessments = source.assessments(utility, identifiers)
                    if assessments:
                        body["runAssessment"] = {
                            "status": "evaluated", "evaluations": assessments,
                            "reason": "Persisted worker assessments cite selected run EventIds; other inputs may be included.",
                        }
        except (RuntimeError, AzureError, ValueError, KeyError, TypeError):
            LOG.exception("Persisted monitoring signals are unavailable; no healthy empty-state fallback")
            abort(503, "Signals unavailable. No claim about utility health or complete monitoring coverage.")
        return jsonify(body)

    @app.get("/api/utilities/<utility>/monitoring-cases")
    @app.get("/api/utilities/<utility>/monitoring-history")
    def monitoring_history(utility):
        if request.args:
            abort(400, "Retained Monitoring history does not accept a window, run or case filter")
        source = scoped_source(utility, "monitoring")
        if source is None:
            abort(503, "Retained Monitoring history is not configured for this utility")
        try:
            body = (source.history(utility, include_cases=True) if request.path.endswith("/monitoring-cases")
                    else source.history(utility))
            if body["utilityId"] != utility:
                raise ValueError("Monitoring history differs from the authorized utility")
        except (RuntimeError, AzureError, ValueError, KeyError, TypeError):
            LOG.exception("Retained Monitoring history unavailable; no empty-history substitute")
            abort(503, "Retained Monitoring history unavailable; no case count or latest case established")
        return jsonify(body)

    @app.get("/api/utilities/<utility>/iq/read")
    def iq_read(utility):
        if (set(request.args) != {"configurationVersion", "assetIds", "sourceFamilies", "windowStart", "windowEnd"}
                or any(len(request.args.getlist(key)) != 1 for key in request.args)
                or not re.fullmatch(r"[1-9][0-9]{0,9}", request.args["configurationVersion"])):
            abort(400, "One explicit configurationVersion, assetIds, sourceFamilies, windowStart and windowEnd required")
        from .configuration_cosmos import ConfigurationUnavailable
        from .iq_read import IQReadCapacityError, IQReadRequestError, MAX_RESPONSE_BYTES, read_request
        from .monitoring_context import PublishedConfigurationRequired
        selected_version = int(request.args["configurationVersion"])
        assets, families = request.args["assetIds"].split(","), request.args["sourceFamilies"].split(",")
        start, end = request.args["windowStart"], request.args["windowEnd"]
        try:
            selection = read_request(utility, selected_version, assets, families, start, end, datetime.now(timezone.utc))
        except IQReadRequestError as error:
            abort(400, str(error))
        source = scoped_source(utility, "iq")
        if source is None:
            abort(503, "Unified IQ reader is not configured; no sample or draft fallback")
        try:
            body = source.read(utility, selected_version, assets, families, start, end)
            if (body["utilityId"] != utility or body["workspaceId"] != settings.workspace
                    or body["request"] != selection or body["context"]["approvalVerified"] is not True):
                raise ContextUnavailable("Unified IQ package differs from the authorized request")
            result = jsonify(body)
            if len(result.get_data()) > MAX_RESPONSE_BYTES:
                raise IQReadCapacityError("Unified IQ response exceeds 1,000,000 bytes; narrow the window/assets/sources")
        except IQReadRequestError as error:
            abort(400, str(error))
        except IQReadCapacityError as error:
            LOG.warning("Unified IQ read exceeds the response capacity; no truncated fallback")
            abort(413, str(error))
        except PublishedConfigurationRequired as error:
            abort(409, str(error))
        except AssetNotFound as error:
            abort(404, str(error))
        except (ConfigurationUnavailable, ContextUnavailable, AzureError, ValueError, TypeError, KeyError):
            LOG.exception("Unified IQ read unavailable or invalid; no substituted evidence")
            abort(503, "Unified IQ package unavailable or invalid; no sample, draft or healthy fallback")
        return result, 503 if body["sourceErrors"] else 200

    @app.get("/api/utilities/<utility>/iq/monitoring-context")
    def monitoring_context(utility):
        if (set(request.args) != {"configurationVersion"}
                or len(request.args.getlist("configurationVersion")) != 1
                or not re.fullmatch(r"[1-9][0-9]{0,9}", request.args["configurationVersion"])
                or int(request.args["configurationVersion"]) > 2_147_483_647):
            abort(400, "One explicit published configurationVersion is required")
        source = scoped_source(utility, "context")
        if source is None:
            abort(503, "Monitoring context reader is not enabled; no draft or sample fallback")
        from .configuration_cosmos import ConfigurationUnavailable
        from .monitoring_context import PublishedConfigurationRequired
        try:
            body = source.read(utility, int(request.args["configurationVersion"]))
            if (body["utilityId"] != utility
                    or body["configuration"]["version"] != int(request.args["configurationVersion"])
                    or body["evaluation"]["utilityId"] != utility
                    or body["runtimeActivation"] != "not-connected"):
                raise ContextUnavailable("Monitoring context response differs from the admitted request")
        except PublishedConfigurationRequired as error:
            abort(409, str(error))
        except (ConfigurationUnavailable, ContextUnavailable, AzureError, ValueError, TypeError, KeyError):
            LOG.exception("Monitoring context read failed; no substituted settings or evidence")
            abort(503, "Monitoring context unavailable or invalid; no draft or sample fallback")
        return jsonify(body)

    @app.get("/api/utilities/<utility>/iq/assets/<asset>")
    def iq_asset(utility, asset):
        if utility != UTILITY:
            abort(403, "Utility is outside assigned scope")
        if (set(request.args) != {"contextVersion", "windowMinutes"}
                or any(len(request.args.getlist(key)) != 1 for key in request.args)):
            abort(400, "Only one explicit contextVersion and bounded windowMinutes are accepted")
        try:
            identifier = asset_identifier(asset)
            version = context_version(request.args["contextVersion"])
            minutes = bounded_minutes(request.args["windowMinutes"])
        except ValueError as error:
            LOG.warning("Rejected out-of-contract IQ query")
            abort(400, str(error))
        if iq_provider is None:
            abort(503, "IQ context backend is not configured; no seed or fixture fallback")
        try:
            body = iq_provider.asset(identifier, version, minutes)
            if (body["utilityId"] != UTILITY or body["asset"]["id"] != identifier
                    or body["context"]["version"] != version
                    or body["queryPlan"]["workspaceId"] != settings.workspace
                    or body["queryPlan"]["windowMinutes"] != minutes):
                raise ContextUnavailable("IQ result differs from configured scope or selected inputs")
        except AssetNotFound as error:
            abort(404, str(error))
        except (AzureError, ContextUnavailable, ValueError, TypeError, KeyError):
            LOG.exception("IQ context/evidence lookup unavailable or invalid")
            abort(503, "IQ context/evidence lookup unavailable or invalid; no sample fallback")
        return jsonify(body), 503 if body["sourceErrors"] else 200

    @app.get("/api/utilities/<utility>/security")
    def network_security(utility):
        if utility != UTILITY:
            abort(403, "Utility is outside assigned scope")
        if set(request.args) - {"windowMinutes"} or any(len(request.args.getlist(key)) != 1 for key in request.args):
            abort(400, "Only one bounded windowMinutes parameter is accepted")
        try:
            minutes = bounded_minutes(request.args.get("windowMinutes", "15"))
        except ValueError as error:
            LOG.warning("Rejected out-of-contract security query")
            abort(400, str(error))
        try:
            body = provider.security_snapshot(minutes)
        except AzureError:
            LOG.exception("Security evidence authorization unavailable")
            abort(503, "Security evidence authorization unavailable; no credential fallback")
        return jsonify(body), 503 if body["sourceErrors"] else 200

    @app.post("/api/utilities/<utility>/knowledge-candidates")
    def knowledge_extract(utility):
        if utility != UTILITY:
            abort(403, "Utility is outside assigned scope")
        if request.args or request.mimetype != "multipart/form-data":
            abort(400, "A bounded document upload without query parameters is required")
        if (set(request.form) != {"documentId", "version"}
                or set(request.files) != {"document"}
                or any(len(request.form.getlist(key)) != 1 for key in request.form)
                or len(request.files.getlist("document")) != 1):
            abort(400, "One document, documentId and version are required")
        upload = request.files["document"]
        kind = {".md": "markdown", ".txt": "text", ".docx": "docx"}.get(
            Path(upload.filename or "").suffix.lower())
        try:
            asset_identifier(request.form["documentId"])
            context_version(request.form["version"])
            if kind is None:
                raise ValueError("Only Markdown, UTF-8 text and DOCX are accepted; no PDF/OCR fallback")
            source = upload.read(128 * 1024 + 1)
            if not 0 < len(source) <= 128 * 1024:
                raise ValueError("Web review accepts documents up to 128 KiB")
        except ValueError as error:
            LOG.warning("Rejected document review input; document content not logged")
            abort(400, str(error))
        if iq_provider is None:
            abort(503, "Pinned Cosmos context is not configured; no seed fallback")
        try:
            context, _ = iq_provider.context_source.read("1.0.0", datetime.now(timezone.utc))
        except (AzureError, ContextUnavailable, ValueError, TypeError, KeyError):
            LOG.exception("Document reference context unavailable")
            abort(503, "Pinned Cosmos context unavailable; no candidate prepared")
        try:
            result = knowledge.extract(source, kind, request.form["documentId"], request.form["version"], context)
        except (ValueError, TypeError, KeyError, zipfile.BadZipFile, ParseError, DefusedXmlException):
            LOG.warning("Document extraction rejected; document content not logged")
            abort(400, "Document is malformed, unsafe or exceeds extraction bounds; no candidate prepared")
        return jsonify(result)

    @app.post("/api/utilities/<utility>/case-drafts")
    def case_draft(utility):
        if utility != UTILITY:
            abort(403, "Utility is outside assigned scope")
        if request.args:
            abort(400, "Case preparation does not accept query parameters")
        if request.mimetype != "application/json":
            abort(415, "JSON source-reference selection required")
        try:
            value = json.loads(request.get_data().decode("utf-8"),
                               parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            minutes, _ = validate_selection(value, settings.workspace)
        except ValueError as error:
            LOG.warning("Rejected out-of-contract case selection; request content not logged")
            abort(400, str(error))
        context = None
        if value.get("includeImpact", False):
            try:
                context = (context_loader() if context_loader is not None else
                           read_input(Path(__file__).with_name("candidate_context.json")))
                valid_from, _ = checked_context(context)
                if context["status"] != "review-required" or valid_from > datetime.now(timezone.utc):
                    raise ValueError("Only currently valid unreviewed candidate context is accepted")
            except (OSError, ValueError, KeyError, TypeError):
                LOG.exception("Candidate impact context unavailable or invalid")
                abort(503, "Candidate impact context unavailable or invalid; no draft prepared")
        body = query_snapshot(minutes)
        if body["sourceErrors"]:
            abort(503, "Evidence query is partial; no draft prepared")
        try:
            now = datetime.now(timezone.utc)
            packet = (build_impact_draft(selected_case_input(value, body, settings.workspace), context, now)
                      if context is not None else prepare_selection(value, body, settings.workspace, now))
        except SelectionUnavailable as error:
            abort(409, str(error))
        except (ValueError, KeyError, TypeError):
            LOG.exception("Requeried case evidence failed contract verification")
            abort(503, "Requeried evidence failed contract verification; no draft prepared")
        return jsonify(packet)

    return app


def settings_from_environment():
    return PortalSettings(
        audience=os.environ["EVIDENCE_API_AUDIENCE"], client_id=os.environ["EVIDENCE_SPA_CLIENT_ID"],
        workspace=os.environ["EVIDENCE_WORKSPACE_ID"], origin=os.environ["EVIDENCE_PORTAL_ORIGIN"],
        readers=json.loads(os.environ["EVIDENCE_READERS"]),
        hosting_mode=os.environ.get("EVIDENCE_HOSTING_MODE", "direct-tls"),
    )


def from_environment():
    settings = settings_from_environment()
    credential = ManagedIdentityCredential()
    provider = MonitorEvidence(settings.workspace, credential)
    endpoint = os.environ.get("EVIDENCE_IQ_COSMOS_ENDPOINT", "")
    version = os.environ.get("EVIDENCE_IQ_CONTEXT_VERSION", "")
    if bool(endpoint) != bool(version):
        raise ValueError("IQ requires both an admitted Cosmos endpoint and pinned context version")
    if version and version != "1.0.0":
        raise ValueError("Only the admitted existing context version 1.0.0 may be read")
    iq_provider = (UtilityIQ(CosmosContext(PrivateContextContainer(endpoint, version, credential)),
                             provider, settings.workspace) if endpoint else None)
    app = create_app(settings, provider, iq_provider=iq_provider)
    assignments = os.environ.get("EVIDENCE_CONFIGURATION_EDITORS", "")
    publication = os.environ.get("EVIDENCE_CONFIGURATION_PUBLISHING", "false")
    if publication not in ("true", "false") or publication == "true" and not assignments:
        raise ValueError("Explicit configuration assignments and true/false publication setting required")
    publishing = publication == "true"
    monitoring = os.environ.get("EVIDENCE_MONITORING_CONTEXT_ENABLED", "false")
    native_security = os.environ.get("EVIDENCE_NATIVE_SECURITY", "")
    review_pins = os.environ.get("EVIDENCE_MONITORING_CONTEXT_REVIEWS", "")
    knowledge_settings = os.environ.get("EVIDENCE_MONITORING_KNOWLEDGE", "")
    procedure_settings = os.environ.get("EVIDENCE_PROCEDURE_LIBRARY", "")
    runtime_settings = os.environ.get("EVIDENCE_MONITORING_RUNTIME", "")
    followup_settings = os.environ.get("EVIDENCE_MONITORING_FOLLOWUP", "")
    synthetic_settings = os.environ.get("EVIDENCE_SYNTHETIC_DATA", "")
    if synthetic_settings and (not assignments or not publishing):
        raise ValueError("Synthetic generation requires explicit cloud administrator assignments and publication")
    if (monitoring not in ("true", "false") or monitoring == "true" and not publishing
            or monitoring != "true" and (
                review_pins or knowledge_settings or runtime_settings or procedure_settings or native_security or followup_settings)):
        raise ValueError("Monitoring context reads require explicit enablement and published configurations")
    runtime_settings = json.loads(runtime_settings, parse_constant=invalid_constant,
                                  object_pairs_hook=unique_fields) if runtime_settings else None
    if runtime_settings is not None and not isinstance(runtime_settings, dict):
        raise ValueError("Explicit monitoring runtime object required")
    admin = None
    if assignments:
        if not endpoint:
            raise ValueError("Cloud configuration drafts require the admitted private Cosmos endpoint")
        from werkzeug.middleware.dispatcher import DispatcherMiddleware
        from .utility_admin import checked_assignments, create_admin_app
        from .configuration_cosmos import CosmosConfigurationStore, PrivateConfigurationContainer
        assignments = json.loads(assignments, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        grants = checked_assignments(assignments)
        if not publishing and any(set(permissions) != {"view", "edit"} for utilities in grants.values()
               for permissions in utilities.values()):
            raise ValueError("Cloud slice permits explicit view/edit grants only")
        utilities = {utility for bindings in grants.values() for utility in bindings}
        if monitoring == "true" and UTILITY not in utilities:
            raise ValueError("Monitoring context requires the initial evidence utility's configuration scope")
        configuration_store = CosmosConfigurationStore(
            PrivateConfigurationContainer(endpoint, credential, publication_enabled=publishing),
            utilities, publication_enabled=publishing,
            monitoring_supported=monitoring == "true")
        knowledge_source, procedures = None, None
        if monitoring == "true":
            from .monitoring_context import MonitoringContext
            from .monitoring_knowledge import PrivateMonitoringKnowledge
            reviews = json.loads(review_pins, parse_constant=invalid_constant,
                                 object_pairs_hook=unique_fields) if review_pins else {}
            knowledge_source = None
            if knowledge_settings:
                configured = json.loads(knowledge_settings, parse_constant=invalid_constant,
                                        object_pairs_hook=unique_fields)
                if not isinstance(configured, dict) or set(configured) != {"endpoint", "grants"}:
                    raise ValueError("Exact knowledge endpoint and approved reference grants required")
                if not isinstance(configured["grants"], dict) or set(configured["grants"]) - {UTILITY}:
                    raise ValueError("Knowledge reads cannot expand initial evidence utility scope")
                knowledge_source = PrivateMonitoringKnowledge(configured["endpoint"], credential, configured["grants"])
            if procedure_settings:
                from .procedure_library import PrivateProcedureBlobs, ProcedureLibrary
                from .monitoring_state import PrivateWorkflowContainer
                configured = json.loads(procedure_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
                if not isinstance(configured, dict) or set(configured) != {"endpoint"}:
                    raise ValueError("Explicit private procedure Blob endpoint required")
                procedures = ProcedureLibrary(
                    PrivateWorkflowContainer(endpoint, credential, document_id="procedure-library"),
                    PrivateProcedureBlobs(configured["endpoint"], credential), legacy=knowledge_source)
                knowledge_source = procedures
                app.config["PROCEDURE_LIBRARY"] = procedures
            app.config["MONITORING_CONTEXT_PROVIDER"] = MonitoringContext(
                UTILITY, settings.workspace, configuration_store, iq_provider.context_source, provider,
                reviews=reviews, knowledge=knowledge_source)
            from .iq_read import UnifiedIQReader
            from .native_security import NativeSecurityEvidence
            native = (NativeSecurityEvidence(settings.workspace, credential, json.loads(
                native_security, parse_constant=invalid_constant, object_pairs_hook=unique_fields))
                      if native_security else None)
            app.config["IQ_READ_PROVIDER"] = UnifiedIQReader(
                app.config["MONITORING_CONTEXT_PROVIDER"], provider, native=native)
        admin = create_admin_app(settings, configuration_store, assignments, cloud_drafts=True,
                                 cloud_publication=publishing, base_path="/administration", procedures=procedures,
                                 cyber_review_enabled=bool(os.environ.get("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", "")))
        if synthetic_settings:
            from .synthetic_data import PrivateSyntheticUploader, SyntheticData
            from .monitoring_state import PrivateWorkflowContainer
            configured = json.loads(synthetic_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            uploader = PrivateSyntheticUploader(configured, credential)
            if not any("test-generate" in bindings.get(UTILITY, ()) for bindings in grants.values()):
                raise ValueError("Synthetic generation requires an explicit initial-utility test-generate assignment")
            admin.config["SYNTHETIC_DATA"] = SyntheticData(
                PrivateWorkflowContainer(endpoint, credential, document_id="synthetic-tests"),
                configuration_store, uploader, provider, configured["configurationVersion"],
                downstream=lambda: {
                    "monitoringEnabled": bool(app.config.get("MONITORING_RUNTIME")
                                              and app.config["MONITORING_RUNTIME"].enabled
                                              and app.config["MONITORING_RUNTIME"].scheduled_enabled),
                    "notificationsEnabled": bool(app.config.get("MONITORING_RUNTIME")
                                                  and app.config["MONITORING_RUNTIME"].notifications_enabled)})
        app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/administration": admin.wsgi_app})
        app.config["UTILITY_ADMIN_ENABLED"] = True
    if runtime_settings is not None:
        from .monitoring_runtime import MonitoringRuntime
        app.config["MONITORING_RUNTIME"] = MonitoringRuntime(
            runtime_settings, endpoint, credential, app.config["MONITORING_CONTEXT_PROVIDER"],
            iq_reader=app.config["IQ_READ_PROVIDER"])
    targeted_settings = os.environ.get("EVIDENCE_SYNTHETIC_EXECUTION", "")
    if targeted_settings:
        from .synthetic_execution import SyntheticExecution
        from .utility_config import fields
        configured = json.loads(targeted_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        fields(configured, "enabled utilityId configurationVersion queueOnly recipient followup")
        if type(configured["enabled"]) is not bool or type(configured["queueOnly"]) is not bool:
            raise ValueError("Explicit targeted execution and notification mode required")
        if configured["enabled"]:
            if not assignments or not synthetic_settings or runtime_settings is None:
                raise ValueError("Targeted execution requires existing administration, ingestion and runtime bindings")
            from .targeted_case_followup import create_targeted_followup
            runtime = app.config["MONITORING_RUNTIME"]
            pipeline = create_targeted_followup(configured["followup"], runtime.workflow,
                app.config["MONITORING_CONTEXT_PROVIDER"], provider, credential,
                app.config["IQ_READ_PROVIDER"], runtime_settings["agentEndpoint"],
                ready=lambda: not runtime.stopping.is_set())
            admin.config["SYNTHETIC_EXECUTION"] = SyntheticExecution(
                configured, admin.config["SYNTHETIC_DATA"], runtime, pipeline=pipeline)
    if followup_settings:
        from .monitoring_followup import create_followup
        configured = json.loads(followup_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        if (not assignments or runtime_settings is None
                or not isinstance(configured, dict)
                or any(configured.get(key) != runtime_settings.get(key) for key in (
                    "agentEndpoint", "emailEndpoint", "senderAddress", "recipient"))):
            raise ValueError("Manual follow-up requires the same owned Monitoring project/email bindings")
        def workers_paused():
            monitoring_worker = app.config["MONITORING_RUNTIME"]
            cyber_worker = app.config.get("CYBER_IMPACT_RUNTIME")
            return (monitoring_worker is not None and monitoring_worker.enabled is False
                    and (monitoring_worker.thread is None or not monitoring_worker.thread.is_alive())
                    and (cyber_worker is None or cyber_worker.enabled is False))
        followup = create_followup(configured, endpoint, credential, app.config["MONITORING_CONTEXT_PROVIDER"],
                                   provider, paused=workers_paused, iq_reader=app.config["IQ_READ_PROVIDER"])
        app.config["MONITORING_FOLLOWUP"] = followup
        admin.config["MONITORING_FOLLOWUP"] = followup
    cyber_assignments = os.environ.get("EVIDENCE_CYBER_REVIEW_ASSIGNMENTS", "")
    coordinator_settings = os.environ.get("EVIDENCE_RESPONSE_COORDINATOR", "")
    if coordinator_settings and not cyber_assignments:
        raise ValueError("Response Coordinator requires explicit investigation assignments")
    impact_settings = os.environ.get("EVIDENCE_CYBER_IMPACT_RUNTIME", "")
    if impact_settings and not cyber_assignments:
        raise ValueError("Cyber-impact runtime requires explicit cyber-review assignments")
    if cyber_assignments:
        from werkzeug.middleware.dispatcher import DispatcherMiddleware
        from .cyber_review import CyberReview
        from .cyber_review_api import create_cyber_review_app
        from .monitoring_state import CosmosWorkflowStore, PrivateWorkflowContainer
        context = app.config["MONITORING_CONTEXT_PROVIDER"]
        if context is None:
            raise ValueError("Cyber review requires the independently published, reviewed monitoring-context reader")
        grants = json.loads(cyber_assignments, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        store = CosmosWorkflowStore(
            PrivateWorkflowContainer(endpoint, credential, document_id="cyber-review"),
            [UTILITY], document_id="cyber-review")
        review = CyberReview(store, context)
        impact = None
        if impact_settings:
            from .cyber_impact_runtime import CyberImpactRuntime
            configured = json.loads(impact_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            runtime = CyberImpactRuntime(configured, endpoint, credential, review, provider,
                monitoring_assessor=getattr(app.config["MONITORING_RUNTIME"], "assessor", None))
            app.config["CYBER_IMPACT_RUNTIME"] = runtime
            impact = runtime.workflow
        coordinator = None
        if coordinator_settings:
            from .response_coordinator import CoordinatorSources, ResponseCoordinator
            configured = json.loads(coordinator_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if not isinstance(configured, dict) or type(configured.get("enabled")) is not bool:
                raise ValueError("Exact explicit Response Coordinator gate required")
            assessor, daily_limit = None, 1
            if set(configured) != {"enabled"}:
                from .response_coordinator_foundry import ResponseCoordinatorAssessor
                from .monitoring_state import DAILY_ASSESSMENT_LIMIT
                from .utility_config import fields, integer
                fields(configured, "enabled agentEnabled projectEndpoint agentVersion dailyLimit")
                integer(configured["dailyLimit"], 1, DAILY_ASSESSMENT_LIMIT)
                daily_limit = configured["dailyLimit"]
                if type(configured["agentEnabled"]) is not bool:
                    raise ValueError("Explicit separate Coordinator model gate required")
                if configured["agentEnabled"]:
                    if not configured["enabled"]:
                        raise ValueError("Coordinator AI requires the human workflow")
                    assessor = ResponseCoordinatorAssessor(
                        configured["projectEndpoint"], credential, agent_version=configured["agentVersion"],
                        workspace=settings.workspace)
                elif configured["projectEndpoint"] != "" or configured["agentVersion"] != "":
                    raise ValueError("Disabled Coordinator AI must not carry an active agent binding")
            if configured["enabled"]:
                coordinator = ResponseCoordinator(
                    PrivateWorkflowContainer(endpoint, credential, document_id="response-coordinator"),
                    CoordinatorSources(review, impact), assessor=assessor, daily_limit=daily_limit)
        app.config["RESPONSE_COORDINATOR_ENABLED"] = coordinator is not None
        app.config["RESPONSE_COORDINATOR"] = coordinator
        from .security_alerts import SecurityAlerts
        alerts = SecurityAlerts(getattr(app.config["IQ_READ_PROVIDER"], "native", None), provider)
        cyber = create_cyber_review_app(settings, review, grants, impact=impact, coordinator=coordinator,
                                      alert_reader=alerts)
        app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/cyber-review": cyber.wsgi_app})
        app.config["CYBER_REVIEW_ENABLED"] = True
        app.config["CYBER_REVIEW_SELF_APPROVAL"] = any(
            "review-own" in permissions for utilities in grants.values() for permissions in utilities.values())
    sync_settings = os.environ.get("EVIDENCE_UTILITY_SYNC", "")
    if sync_settings:
        from .utility_sync import create_services
        configuration_grants = checked_assignments(assignments) if assignments else {}
        if (not assignments or not publishing or monitoring != "true" or runtime_settings is None
                or not synthetic_settings or UTILITY_SYNC not in utilities
                or not any("test-generate" in bindings.get(UTILITY_SYNC, ()) for bindings in configuration_grants.values())
                or not any(UTILITY_SYNC in bindings for bindings in settings.readers.values())):
            raise ValueError("Utility-Sync requires explicit publication, reader, generator and existing resource bindings")
        configured = json.loads(sync_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
        sources = create_services(
            configured, settings=settings, endpoint=endpoint, credential=credential, configurations=configuration_store,
            contexts=iq_provider.context_source.container, monitoring_binding=runtime_settings,
            ingestion_binding=json.loads(synthetic_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields),
            followup_binding=json.loads(followup_settings, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
            if followup_settings else None)
        app.config["UTILITY_SYNC_SERVICES"] = sources
        admin.config["UTILITY_SYNC_SYNTHETIC_DATA"] = sources["synthetic"]
        admin.config["UTILITY_SYNC_FOLLOWUP"] = sources["followup"]
    from .workspace_session import install_from_environment
    install_from_environment(app, admin, settings, endpoint, credential, os.environ)
    return app
