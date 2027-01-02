"""Opt-in utility administration; draft persistence never activates runtime configuration."""
import json
import logging
import sqlite3
import base64
import hashlib
from pathlib import Path
import re

from flask import Flask, abort, g, jsonify, make_response, render_template, request
import jwt

from .case_handoff import unique_fields
from .evidence import invalid_constant, TENANT
from .evidence_api import EntraReader
from .utility_config import ConfigurationConflict, ConfigurationDenied, fields, identifier
from .configuration_cosmos import ConfigurationUnavailable
from .authorization import assignment_principal
from .monitoring_state import WorkflowCapacity, WorkflowConflict, WorkflowUnavailable
from .monitoring_knowledge import KnowledgeNotApproved, KnowledgeUnavailable
from .monitoring_followup import FollowupUnavailable
from .utility_scope import UTILITY_SYNC

LOG = logging.getLogger(__name__)
PERMISSIONS = {"view", "edit", "approve", "publish", "approve-own-poc", "approve-own",
               "procedure-view", "procedure-upload", "procedure-review", "procedure-publish", "test-generate"}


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
            if any(item.startswith("procedure-") for item in permissions) and "procedure-view" not in permissions:
                raise ValueError("Procedure changes require explicit procedure-view authority")
            result[actor][utility] = tuple(permissions)
    return result


def create_admin_app(settings, store, assignments, reader=None, *, cloud_drafts=False,
                     cloud_publication=False, base_path="", cyber_review_enabled=False, procedures=None,
                     monitoring_followup=None, synthetic_data=None):
    """Opt-in administration; publication is explicit and never activates runtime."""
    if cloud_publication and (not cloud_drafts or not getattr(store, "publication_enabled", False)):
        raise ValueError("Cloud publication requires an explicitly enabled cloud store")
    if procedures is not None and not cloud_publication:
        raise ValueError("Procedure management requires explicit cloud publication support")
    grants = checked_assignments(assignments)
    reader = reader or EntraReader(settings)
    app = Flask(__name__)
    app.config["MONITORING_FOLLOWUP"] = monitoring_followup
    app.config["SYNTHETIC_DATA"] = synthetic_data
    app.config["UTILITY_SYNC_SYNTHETIC_DATA"] = None
    app.config["SYNTHETIC_EXECUTION"] = None
    app.config["UTILITY_SYNC_FOLLOWUP"] = None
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
        })
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self' https://login.microsoftonline.com; img-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        return response

    def denied(error):
        return jsonify(error=error.description), error.code

    for code in (400, 401, 403, 404, 405, 409, 413, 415, 503):
        app.register_error_handler(code, denied)

    @app.errorhandler(ConfigurationUnavailable)
    @app.errorhandler(WorkflowUnavailable)
    @app.errorhandler(WorkflowConflict)
    @app.errorhandler(WorkflowCapacity)
    @app.errorhandler(KnowledgeUnavailable)
    @app.errorhandler(sqlite3.Error)
    def unavailable(error):
        LOG.exception("Configuration storage failure")
        return jsonify(error="Configuration storage unavailable; reload before retrying"), 503

    @app.errorhandler(FollowupUnavailable)
    def followup_unavailable(error):
        return jsonify(error=str(error)), 503

    @app.errorhandler(ConfigurationConflict)
    def procedure_conflict(error):
        LOG.warning("Procedure revision/publication conflict; reload required")
        return jsonify(error=str(error)), 409

    @app.errorhandler(ConfigurationDenied)
    def procedure_denied(error):
        LOG.warning("Procedure review/publication authority denied")
        return jsonify(error=str(error)), 403

    @app.errorhandler(KnowledgeNotApproved)
    def procedure_missing(error):
        return jsonify(error=str(error)), 404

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
                               monitoring_followup_enabled=app.config["MONITORING_FOLLOWUP"] is not None,
                               synthetic_data_enabled=app.config["SYNTHETIC_DATA"] is not None,
                               procedures_enabled=procedures is not None,
                               poc_self_approval=cloud_publication and any(
                                   "approve-own-poc" in permissions
                                   for utilities in grants.values() for permissions in utilities.values()),
                               role_self_approval=cloud_publication and any(
                                   "approve-own" in permissions
                                   for utilities in grants.values() for permissions in utilities.values()),
                               context_tags=[(tag, kind, MAP[tag], METRICS[tag][0], SCALE)
                                             for tag, kind in TAG_TYPES.items()])

    @app.get("/simulation")
    def simulation():
        path = Path(__file__).resolve().parents[2] / "docs" / "simulations" / "data-decision-simulation.html"
        content = path.read_text(encoding="utf-8")
        # The standalone artifact stays offline; only this private portal response can use the API.
        content = re.sub(r'\s*<meta http-equiv="Content-Security-Policy"[^>]+>', "", content)
        navigation_css = (Path(__file__).resolve().parent / "static" / "primary_navigation.css").read_text(encoding="utf-8")
        content = content.replace("</head>", "<style>" + navigation_css + "</style>\n</head>", 1)
        navigation = render_template(
            "simulation_data.html", part="navigation", admin_base=base_path, cloud_drafts=cloud_drafts,
            cyber_review_enabled=cyber_review_enabled)
        content = re.sub(r"(<body\b[^>]*>)", lambda match: match[0] + "\n" + navigation, content, count=1)
        content = content.replace('<button id="step">', render_template(
            "simulation_data.html", part="controls") + '\n      <button id="step">', 1)
        content = content.replace('<p class="hint">', render_template(
            "simulation_data.html", part="panel") + '\n    <p class="hint">', 1)
        content = content.replace(
            "This self-contained page makes no network requests, invokes no agents, writes nothing to Azure, sends no email and controls no equipment.",
            "Play, Next and Reset are browser-only. Select Real utility test for the configured data-backed workflow, after sign-in, separate execution authority and fresh explicit consent.")
        content = content.replace(
            "The future Log Analytics synthetic-data generator and end-to-end testing are separate.",
            "Real mode follows exact saved run receipts. Demo animation never establishes Azure processing; historical continuation and human review remain separately authorized.")
        content = content.replace("</body>", render_template(
            "simulation_data.html", part="scripts", admin_base=base_path) + "\n</body>")
        content = content.replace("WATERGUARD / DESIGN SIMULATION / NO LIVE DATA OR CONTROL",
                                  "WATERGUARD / SIMULATION")
        sources = {
            tag: " ".join(
                "'sha256-" + base64.b64encode(hashlib.sha256(block.encode("utf-8")).digest()).decode() + "'"
                for block in re.findall(fr"<{tag}>(.*?)</{tag}>", content, re.DOTALL)
            ) for tag in ("script", "style")
        }
        response = make_response(content)
        response.headers["Content-Security-Policy"] = (
            f"default-src 'none'; script-src 'self' {sources['script']}; style-src {sources['style']}; "
            "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'none'; object-src 'none'")
        return response

    @app.get("/admin-config")
    def config():
        return jsonify(tenantId=TENANT, clientId=settings.client_id, origin=settings.origin,
                       authMode="server-session" if app.config.get("WORKSPACE_SESSION_ENABLED") else "browser-pkce",
                       scope=f"api://{settings.audience}/Configuration.Manage",
                       publicationScope=publication_scope, runtimeActivation="not-connected",
                       cyberReviewEnabled=cyber_review_enabled,
                       monitoringFollowupEnabled=app.config["MONITORING_FOLLOWUP"] is not None,
                       syntheticDataEnabled=app.config["SYNTHETIC_DATA"] is not None,
                       syntheticWorkflowEnabled=app.config["SYNTHETIC_EXECUTION"] is not None,
                       syntheticWorkflowUtility=(app.config["SYNTHETIC_EXECUTION"].source.utility
                                                 if app.config["SYNTHETIC_EXECUTION"] is not None else None),
                       syntheticUtilities=([ "utility-demo-001"] if app.config["SYNTHETIC_DATA"] is not None else [])
                       + ([UTILITY_SYNC] if app.config["UTILITY_SYNC_SYNTHETIC_DATA"] is not None else []),
                       procedureLibraryEnabled=procedures is not None,
                       combinedContextPublication=cloud_publication,
                       basePath=base_path, redirectUri=settings.origin + base_path + "/",
                       actions=["create", "save"] if drafts_only else ["create", "save", "restore", "approve", "publish"])

    @app.get("/api/configuration/utilities")
    def utilities():
        return jsonify(utilities=[
            {"utilityId": utility, "displayName": "Utility-Sync" if utility == UTILITY_SYNC else utility,
             "permissions": list(permissions)}
            for utility, permissions in sorted(g.grants.items())
        ], runtimeActivation="not-connected")

    @app.route("/api/configuration/utilities/<utility>/synthetic-data", methods=["GET", "POST"])
    def synthetic_tests(utility):
        from .evidence import UTILITY
        from .evidence_query import SourceUnavailable
        assigned(utility, "test-generate" if request.method == "POST" else "view")
        source = (app.config["UTILITY_SYNC_SYNTHETIC_DATA"] if utility == UTILITY_SYNC
                  else app.config["SYNTHETIC_DATA"] if utility == UTILITY else None)
        if source is None:
            abort(403, "Synthetic generation is not enabled for this utility")
        if request.method == "POST" and request.args or (
                request.method == "GET" and (set(request.args) - {"runId"}
                                            or len(request.args.getlist("runId")) > 1)):
            abort(400, "Only one selected runId is accepted for read-only results")
        try:
            if request.method == "POST":
                value = procedure_body("runId previousRunId scenario confirmed")
                return jsonify(utilityId=utility, run=source.start(g.actor, value)), 202
            return jsonify(source.read(request.args.get("runId")))
        except KeyError:
            abort(404, "Synthetic run not found in this utility")
        except (WorkflowConflict, WorkflowCapacity) as error:
            LOG.warning("Synthetic submission held: %s", error)
            abort(409, str(error))
        except (WorkflowUnavailable, SourceUnavailable) as error:
            LOG.exception("Synthetic test storage/ingestion unavailable; no replay")
            abort(503, str(error))
        except (ValueError, TypeError, UnicodeError):
            LOG.warning("Rejected synthetic input; body not logged")
            abort(400, "One exact bounded synthetic scenario and canonical run IDs are required")

    @app.route("/api/configuration/utilities/<utility>/synthetic-workflow", methods=["GET", "POST"])
    def synthetic_workflow(utility):
        assigned(utility, "test-generate" if request.method == "POST" else "view")
        service = app.config["SYNTHETIC_EXECUTION"]
        if service is None or service.source.utility != utility:
            abort(403, "Targeted real workflow is not configured for this utility; no upload started")
        if (request.method == "POST" and request.args
                or request.method == "GET" and (set(request.args) - {"runId"}
                                               or len(request.args.getlist("runId")) > 1)):
            abort(400, "Only one selected runId is accepted for read-only results")
        try:
            if request.method == "POST":
                token = request.headers.get("Authorization", "")
                reader.claims(token[7:] if token.startswith("Bearer ") else "",
                              "Configuration.Manage", "Configuration.Administrator")
                value = procedure_body("runId previousRunId scenario confirmed recipient")
                return jsonify(service.start(g.actor, value)), 202
            value = service.read(request.args.get("runId"))
            try:
                token = request.headers.get("Authorization", "")
                reader.claims(token[7:] if token.startswith("Bearer ") else "",
                              "Configuration.Manage", "Configuration.Administrator")
                value["executionAuthority"] = True
            except jwt.InvalidTokenError:
                value["executionAuthority"] = False
            return jsonify(value)
        except jwt.InvalidTokenError:
            abort(403, "Targeted execution requires Configuration.Administrator independently of ingestion authority")
        except KeyError:
            abort(404, "Synthetic run/task not found in the selected utility")
        except (WorkflowConflict, WorkflowCapacity) as error:
            LOG.warning("Targeted workflow held: %s", error)
            abort(409, str(error))
        except WorkflowUnavailable as error:
            LOG.exception("Targeted workflow unavailable; no replay")
            abort(503, str(error))
        except (ValueError, TypeError, UnicodeError):
            LOG.warning("Rejected targeted workflow input; body not logged")
            abort(400, "One exact scenario, canonical run IDs, consent and configured recipient required")

    @app.route("/api/configuration/utilities/<utility>/advisory-followup/<case_id>", methods=["GET", "POST"])
    def sync_advisory(utility, case_id):
        assigned(utility, "approve" if request.method == "POST" else "view")
        if utility != UTILITY_SYNC:
            abort(403, "Fresh advisory review is scoped only to Utility-Sync")
        if request.args:
            abort(400, "Advisory review does not accept query parameters")
        source = app.config["UTILITY_SYNC_FOLLOWUP"]
        if source is None:
            abort(503, "Utility-Sync advisory continuation is not configured")
        try:
            if request.method == "GET":
                return jsonify(source.snapshot(case_id))
            value = procedure_body("expectedRevision findingsSha256 contentReviewed")
            if value["contentReviewed"] is not True:
                abort(400, "Explicit human attestation of the exact saved advisory draft is required")
            return jsonify(source.review(g.actor, case_id, value["expectedRevision"], value["findingsSha256"]))
        except KeyError:
            abort(404, "Case not found in the selected utility")
        except (ValueError, TypeError, UnicodeError):
            abort(400, "Canonical selected case, exact revision and reviewed findings hash required")

    @app.route("/api/configuration/utilities/<utility>/procedures", methods=["GET", "POST"])
    def procedure_library(utility):
        assigned(utility, "procedure-view")
        if procedures is None or utility != "utility-demo-001":
            abort(403, "Procedure library is not enabled for this utility")
        if request.args:
            abort(400, "Procedure operations do not accept query parameters")
        if request.method == "POST":
            assigned(utility, "procedure-upload")
            value = procedure_body("expectedRevision documentId version sourceFormat sourceBase64")
            try:
                if not isinstance(value["sourceBase64"], str) or len(value["sourceBase64"]) > 43_692:
                    raise ValueError("Source exceeds the bounded upload size")
                source = base64.b64decode(value["sourceBase64"], validate=True)
                procedures.upload(g.actor, value["expectedRevision"], value["documentId"],
                                  value["version"], source, value["sourceFormat"])
            except (ValueError, TypeError, UnicodeError):
                LOG.warning("Rejected procedure upload; content not logged")
                abort(400, "One valid UTF-8 text/Markdown procedure within the upload bounds is required")
        return procedure_response(utility)

    def procedure_body(expected):
        if request.mimetype != "application/json":
            abort(415, "JSON procedure input required")
        try:
            value = json.loads(request.get_data().decode("utf-8"),
                               object_pairs_hook=unique_fields, parse_constant=invalid_constant)
            fields(value, expected)
            return value
        except (ValueError, TypeError, UnicodeError):
            LOG.warning("Rejected procedure action fields; content not logged")
            abort(400, "Exact procedure action fields are required")

    def procedure_response(utility):
        return jsonify(actorId=g.actor, permissions=list(g.grants[utility]), library=procedures.snapshot())

    def followup_source(utility, case_id, permission):
        from .monitoring_followup import CASE_ID
        assigned(utility, permission)
        if utility != "utility-demo-001" or case_id != CASE_ID:
            abort(403, "Monitoring follow-up is restricted to the configured original process case")
        if request.args:
            abort(400, "Monitoring follow-up does not accept query parameters")
        source = app.config["MONITORING_FOLLOWUP"]
        if source is None:
            abort(503, "Manual Monitoring follow-up is not enabled; no workflow is started")
        return source

    @app.get("/api/configuration/utilities/<utility>/monitoring-followup/<case_id>")
    def monitoring_followup_status(utility, case_id):
        source = followup_source(utility, case_id, "view")
        result = source.snapshot()
        if result["sourceSha256"] is None:
            return jsonify(**result, error=result["capabilities"]["restriction"]), 503
        return jsonify(result)

    @app.route("/api/configuration/utilities/<utility>/monitoring-case-workflow/<case_id>", methods=["GET"])
    @app.post("/api/configuration/utilities/<utility>/monitoring-case-workflow/<case_id>/review")
    def targeted_case_workflow(utility, case_id):
        assigned(utility, "approve" if request.method == "POST" else "view")
        service = app.config["SYNTHETIC_EXECUTION"]
        if service is None or utility != service.source.utility:
            abort(503, "Full selected-case accelerator is not configured")
        if request.args:
            abort(400, "Selected-case workflow does not accept query parameters")
        try:
            if request.method == "GET":
                return jsonify(service.pipeline.snapshot(case_id))
            value = procedure_body("expectedRevision sourceSha256 findingsSha256 decision contentReviewed note")
            return jsonify(service.pipeline.review(g.actor, case_id, value["expectedRevision"],
                value["sourceSha256"], value["findingsSha256"], value["decision"],
                value["contentReviewed"], value["note"]))
        except KeyError:
            abort(404, "No exact new-case workflow is saved for this utility")
        except (ValueError, TypeError, UnicodeError):
            abort(400, "Exact saved findings, revision and explicit human review required")

    @app.post("/api/configuration/utilities/<utility>/monitoring-followup/<case_id>/<action>")
    def monitoring_followup_change(utility, case_id, action):
        if action not in ("run", "notify", "review"):
            abort(404, "Unsupported Monitoring follow-up action")
        source = followup_source(utility, case_id, "approve" if action == "review" else "edit")
        if request.mimetype != "application/json":
            abort(415, "JSON Monitoring follow-up input required")
        try:
            value = json.loads(request.get_data().decode("utf-8"),
                               object_pairs_hook=unique_fields, parse_constant=invalid_constant)
            expected = "expectedRevision sourceSha256"
            if action != "run":
                expected += " findingsSha256"
            if action == "review":
                expected += " decision contentReviewed note"
            fields(value, expected)
            if action == "run":
                result = source.run(value["expectedRevision"], value["sourceSha256"])
            elif action == "notify":
                result = source.notify(value["expectedRevision"], value["sourceSha256"], value["findingsSha256"])
            else:
                result = source.review(g.actor, value["expectedRevision"], value["sourceSha256"],
                                       value["findingsSha256"], value["decision"], value["contentReviewed"],
                                       value["note"])
        except (ValueError, TypeError, UnicodeError):
            abort(400, "Exact bounded Monitoring follow-up fields, hashes and literal review acknowledgement required")
        return jsonify(result)

    @app.post("/api/configuration/utilities/<utility>/procedures/<document_id>/<edition>/<action>")
    def procedure_change(utility, document_id, edition, action):
        assigned(utility, "procedure-view")
        if procedures is None or utility != "utility-demo-001":
            abort(403, "Procedure library is not enabled for this utility")
        if request.args or action not in ("review", "publish", "reconcile"):
            abort(400, "Explicit supported procedure action without query parameters required")
        assigned(utility, "procedure-review" if action == "review" else "procedure-publish")
        value = procedure_body("expectedRevision contentSha256" + (
            " decision note contentReviewed" if action == "review" else ""))
        try:
            if action == "review":
                procedures.review(g.actor, value["expectedRevision"], document_id, edition,
                    value["contentSha256"], value["decision"], value["note"], value["contentReviewed"],
                    allow_self_approval="approve-own" in g.grants[utility])
            else:
                procedures.publish(g.actor, value["expectedRevision"], document_id, edition,
                    value["contentSha256"], reconcile=action == "reconcile")
        except (ValueError, TypeError, UnicodeError):
            LOG.warning("Rejected procedure review/publication input; content not logged")
            abort(400, "Invalid procedure identity, revision, review or content hash")
        return procedure_response(utility)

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
