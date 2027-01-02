from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

from flask import Flask, jsonify, request
import pytest
from werkzeug.middleware.dispatcher import DispatcherMiddleware

from target.evidence_api import create_app
from target.workspace_session import COOKIE, LOGIN_COOKIE, SessionConflict, SessionUnavailable, WorkspaceSession, return_path
from test_evidence import settings
from test_evidence_api import portal


@pytest.mark.parametrize("value", [
    "/cases/", "/cases/?utilityId=utility-sync",
    "/cases/?utilityId=utility-demo-001&source=native-report&caseId=11111111-2222-4333-8444-555555555555",
    "/cases/?utilityId=utility-sync&source=monitoring&caseId=11111111-2222-4333-8444-555555555555",
    "/administration/#equipment", "/administration/#procedure-library",
])
def test_case_and_setup_signin_returns_accept_only_supported_selected_workspaces(value):
    assert return_path(value) == value


@pytest.mark.parametrize("value", [
    "/cases/?utilityId=foreign", "/cases/?utilityId=utility-sync&utilityId=utility-demo-001",
    "/cases/?utilityId=utility-sync&source=native-report&caseId=11111111-2222-4333-8444-555555555555",
    "/cases/?utilityId=utility-demo-001&source=monitoring", "/cases/?source=monitoring&caseId=bad",
    "/cases/?utilityId=utility-demo-001&source=monitoring&caseId=bad",
    "/cases/?returnTo=https://example.com", "/cases/#procedure-library", "//example.com/cases/",
])
def test_case_signin_returns_reject_ambiguous_foreign_and_unsupported_source_locations(value):
    with pytest.raises(ValueError):
        return_path(value)


class Store:
    def __init__(self):
        self.records = {}
        self.unavailable = False

    def read(self, key):
        if self.unavailable:
            raise SessionUnavailable("fixture persistence unavailable")
        return deepcopy(self.records.get(key))

    def create(self, record):
        if record["id"] in self.records:
            raise SessionConflict("fixture primary create conflict")
        self.records[record["id"]] = {**deepcopy(record), "_etag": '"1"'}

    def replace(self, record, value):
        current = self.records[record["id"]]
        if record["_etag"] != current["_etag"]:
            raise SessionConflict("fixture conditional conflict")
        revision = int(current["_etag"].strip('"')) + 1
        self.records[record["id"]] = {**deepcopy(value), "_etag": f'"{revision}"'}
        return deepcopy(self.records[record["id"]])

    def confirm(self, record, now):
        current = self.records.get(record["id"])
        if not current or current["kind"] != "session" or current["expiresAt"] <= now or current["csrf"] != record["csrf"]:
            return None
        return self.replace(current, current)

    def revoke(self, key, csrf, *, login=False):
        if self.unavailable:
            raise SessionUnavailable("fixture persistence unavailable")
        current = self.records.get(key)
        if current is None:
            return
        if not login and current["kind"] == "session" and csrf != current["csrf"]:
            raise SessionConflict("fixture CSRF mismatch")
        self.replace(current, {**current, "kind": "revoked", "expiresAt": 0, "csrf": None,
                               "accessToken": None, "flow": None})


class Identity:
    def __init__(self, token="fixture-server-held-token", configuration=None):
        self.token, self.exchanges = token, 0
        self.configuration = configuration or settings()

    def initiate_auth_code_flow(self, scopes, redirect_uri, response_mode):
        assert response_mode == "query"
        assert scopes == [f"api://{settings().audience}/Evidence.Read",
                          f"api://{settings().audience}/Configuration.Manage"]
        assert redirect_uri == self.configuration.origin + "/auth/callback"
        return {"auth_uri": "https://login.microsoftonline.com/fixture", "state": "fixture-correlated-state"}

    def acquire_token_by_auth_code_flow(self, flow, args):
        assert flow["state"] == args["state"]
        self.exchanges += 1
        return {"access_token": self.token, "expires_in": 3600, "token_type": "Bearer"}


@pytest.fixture
def shared():
    store, identity, clock = Store(), Identity(), [1000]
    root = create_app(settings(), SimpleNamespace())
    admin, cyber = Flask("fixture-admin"), Flask("fixture-cyber")
    for application in (admin, cyber):
        application.add_url_rule("/api/fixture", endpoint="fixture",
            view_func=lambda: jsonify(authorization=request.headers.get("Authorization")),
            methods=["GET", "POST"])
    admin.add_url_rule("/api/configuration/utilities/utility-demo-001/synthetic-workflow",
        endpoint="synthetic-workflow-fixture",
        view_func=lambda: jsonify(authorization=request.headers.get("Authorization")),
        methods=["GET", "POST"])
    root.wsgi_app = DispatcherMiddleware(root.wsgi_app, {"/administration": admin.wsgi_app, "/cyber-review": cyber.wsgi_app})
    session = WorkspaceSession(settings(), store, "fixture-not-a-production-secret",
                               clock=lambda: clock[0], client_factory=lambda: identity)
    session.install(root)
    return SimpleNamespace(app=root, session=session, store=store, identity=identity, clock=clock,
                           client=root.test_client())


def sign_in(shared, target="/#signals"):
    started = shared.client.get("/auth/login", base_url=settings().origin, query_string={"returnTo": target})
    assert started.status_code == 303
    result = shared.client.get("/auth/callback", base_url=settings().origin,
                              query_string={"state": "fixture-correlated-state", "code": "fixture-code"})
    assert result.status_code == 303
    assert result.headers["Location"] == target
    assert "fixture-server-held-token" not in result.get_data(as_text=True) + str(result.headers)
    return result


def test_integrated_workflow_cookie_write_requires_fresh_same_origin_csrf(shared):
    sign_in(shared)
    path = "/administration/api/configuration/utilities/utility-demo-001/synthetic-workflow"
    for headers in ({}, {"Origin": settings().origin},
                    {"Origin": settings().origin, "X-WaterGuard-CSRF": "stale"},
                    {"Origin": "https://foreign.example", "X-WaterGuard-CSRF": "stale"}):
        assert shared.client.post(path, base_url=settings().origin, headers=headers).status_code == 403
    csrf = shared.client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    assert shared.client.post(path, base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": csrf}).status_code == 200


@pytest.fixture
def callback_listener():
    pytest.importorskip("fcntl", reason="Exercise the actual Linux Gunicorn parser")
    from gunicorn.config import Config
    from gunicorn.http.parser import RequestParser
    from gunicorn.http.wsgi import create
    from werkzeug.wrappers import Response
    from target.evidence_server import server_options

    configuration = replace(settings(), hosting_mode="container-apps",
        origin="https://ca-swutgt-evidence.fixture.westus3.azurecontainerapps.io")
    options = server_options({"EVIDENCE_HOSTING_MODE": "container-apps"})
    assert options["accesslog"] is None
    cfg = Config()
    for key, value in options.items():
        cfg.set(key, value)
    identity, app = Identity(configuration=configuration), Flask("fixture-callback-parser")
    WorkspaceSession(configuration, Store(), "fixture-not-a-production-secret",
                     client_factory=lambda: identity).install(app)
    client = app.test_client()
    assert client.get("/auth/login", base_url=configuration.origin,
                      headers={"X-Forwarded-Proto": "https"},
                      query_string={"returnTo": "/cases/?utilityId=utility-sync"}).status_code == 303
    cookie = client.get_cookie(LOGIN_COOKIE, domain=configuration.origin.removeprefix("https://")).value

    def callback(length, state="fixture-correlated-state"):
        line = f"GET /auth/callback?state={state}&code=fixture-code-marker-"
        line += "x" * (length - len(line) - len(" HTTP/1.1"))
        raw = (line + " HTTP/1.1\r\nHost: " + configuration.origin.removeprefix("https://")
               + "\r\nX-Forwarded-Proto: https\r\nCookie: " + LOGIN_COOKIE + "=" + cookie
               + "\r\nConnection: close\r\n\r\n").encode("ascii")
        parsed = next(RequestParser(cfg, iter([raw]), ("127.0.0.1", 12345)))
        _, environ = create(parsed, None, ("127.0.0.1", 12345), ("127.0.0.1", 8080), cfg)
        return Response.from_app(app, environ)
    return SimpleNamespace(callback=callback, identity=identity)


@pytest.mark.parametrize("length", [2086, 8190])
def test_long_callback_passes_real_parser_but_keeps_state_and_replay_validation(callback_listener, length, caplog):
    listener = callback_listener
    assert listener.callback(length, state="fixture-mismatched-state").status_code == 400
    assert listener.identity.exchanges == 0
    response = listener.callback(length)
    assert response.status_code == 303
    assert response.headers["Location"] == "/cases/?utilityId=utility-sync"
    assert listener.identity.exchanges == 1
    assert listener.callback(length).status_code == 400
    assert listener.identity.exchanges == 1
    assert "fixture-code-marker-" not in caplog.text
    assert "fixture-correlated-state" not in caplog.text


def test_over_limit_callback_is_rejected_without_code_disclosure_or_exchange(callback_listener, caplog):
    from gunicorn.http.errors import LimitRequestLine
    with pytest.raises(LimitRequestLine) as raised:
        callback_listener.callback(8191)
    assert callback_listener.identity.exchanges == 0
    assert "fixture-code-marker-" not in str(raised.value) + caplog.text
    assert "fixture-correlated-state" not in str(raised.value) + caplog.text


def test_shared_cookie_survives_navigation_across_mounts_and_revokes_globally(shared):
    callback = sign_in(shared, "/administration/#security-review")
    cookie_header = callback.headers.getlist("Set-Cookie")[0]
    assert COOKIE in cookie_header and "Secure" in cookie_header and "HttpOnly" in cookie_header and "SameSite=Lax" in cookie_header
    assert "Domain=" not in cookie_header
    for path in ("/administration/api/fixture", "/cyber-review/api/fixture"):
        result = shared.client.get(path, base_url=settings().origin)
        assert result.json["authorization"] == "Bearer fixture-server-held-token"
    status = shared.client.get("/auth/session", base_url=settings().origin)
    assert status.json["authenticated"] and "accessToken" not in status.json
    assert status.headers["Cache-Control"] == "no-store"
    csrf = status.json["csrfToken"]
    signed_out = shared.client.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": csrf})
    assert signed_out.status_code == 200 and signed_out.json["microsoftSession"] == "unchanged"
    assert shared.client.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}
    assert shared.client.get("/administration/api/fixture", base_url=settings().origin).json["authorization"] is None


def test_logout_revokes_copied_cookie_and_callback_cannot_be_replayed(shared):
    started = shared.client.get("/auth/login", base_url=settings().origin)
    login_cookie = shared.client.get_cookie(LOGIN_COOKIE, domain=settings().origin.removeprefix("https://")).value
    callback = {"state": "fixture-correlated-state", "code": "fixture"}
    assert shared.client.get("/auth/callback", base_url=settings().origin, query_string=callback).status_code == 303
    opaque = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    other = shared.app.test_client()
    other.set_cookie(COOKIE, opaque, domain=settings().origin.removeprefix("https://"))
    other.set_cookie(LOGIN_COOKIE, login_cookie, domain=settings().origin.removeprefix("https://"))
    assert other.get("/auth/callback", base_url=settings().origin, query_string=callback).status_code == 400
    assert shared.identity.exchanges == 1
    csrf = shared.client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    assert shared.client.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": csrf}).status_code == 200
    assert other.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}


def test_parallel_session_confirmations_accept_the_same_stale_read_without_extending_expiry(shared):
    sign_in(shared)
    opaque = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    key = shared.session.key(opaque)
    stale = shared.store.read(key)
    shared.store.read = lambda key: deepcopy(stale)
    for _ in range(3):
        response = shared.client.get("/auth/session", base_url=settings().origin)
        assert response.status_code == 200 and response.json["authenticated"] is True
        assert response.json["expiresAt"] == int(stale["expiresAt"] * 1000)
    assert shared.store.records[key]["expiresAt"] == stale["expiresAt"]


def test_stale_missing_read_does_not_bypass_primary_logout_csrf(shared):
    sign_in(shared)
    csrf = shared.client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    opaque = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    key = shared.session.key(opaque)
    shared.store.read = lambda key: None
    assert shared.client.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": "incorrect"}).status_code == 403
    assert shared.store.records[key]["kind"] == "session"
    assert shared.client.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": csrf}).status_code == 200
    assert shared.store.records[key]["kind"] == "revoked"


@pytest.mark.parametrize("existing", [False, True])
def test_logout_during_code_exchange_cannot_be_revived_by_callback(shared, existing):
    headers = {"Origin": settings().origin}
    old = None
    if existing:
        sign_in(shared)
        old = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
        headers["X-WaterGuard-CSRF"] = shared.client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    shared.client.get("/auth/login", base_url=settings().origin)
    cookie = shared.client.get_cookie(LOGIN_COOKIE, domain=settings().origin.removeprefix("https://")).value
    other = shared.app.test_client()
    other.set_cookie(LOGIN_COOKIE, cookie, domain=settings().origin.removeprefix("https://"))
    if old:
        other.set_cookie(COOKIE, old, domain=settings().origin.removeprefix("https://"))
    acquire = shared.identity.acquire_token_by_auth_code_flow
    def during_exchange(*args):
        result = other.post("/auth/logout", base_url=settings().origin, headers=headers)
        assert result.status_code == 200
        return acquire(*args)
    shared.identity.acquire_token_by_auth_code_flow = during_exchange
    assert shared.client.get("/auth/callback", base_url=settings().origin,
        query_string={"state": "fixture-correlated-state", "code": "fixture"}).status_code == 503
    assert shared.client.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}
    assert not any(record["kind"] == "session" for record in shared.store.records.values())


def test_stale_replica_cannot_restore_revoked_session_or_acknowledge_missing_record(shared):
    sign_in(shared)
    opaque = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    status = shared.client.get("/auth/session", base_url=settings().origin).json
    stale = deepcopy(shared.store.records[shared.session.key(opaque)])
    assert shared.client.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": status["csrfToken"]}).status_code == 200
    other = shared.app.test_client()
    other.set_cookie(COOKIE, opaque, domain=settings().origin.removeprefix("https://"))
    shared.store.read = lambda key: deepcopy(stale)
    assert other.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}
    assert other.get("/administration/api/fixture", base_url=settings().origin).json["authorization"] is None
    shared.store.read = lambda key: None
    shared.store.records[shared.session.key(opaque)] = stale
    assert other.post("/auth/logout", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": status["csrfToken"]}).status_code == 200
    assert shared.store.records[shared.session.key(opaque)]["kind"] == "revoked"


def test_new_sign_in_rotates_existing_session_and_expired_login_is_not_exchanged(shared):
    sign_in(shared)
    old = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    sign_in(shared)
    new = shared.client.get_cookie(COOKIE, domain=settings().origin.removeprefix("https://")).value
    assert old != new
    other = shared.app.test_client()
    other.set_cookie(COOKIE, old, domain=settings().origin.removeprefix("https://"))
    assert other.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}
    shared.client.get("/auth/login", base_url=settings().origin)
    shared.clock[0] += 601
    assert shared.client.get("/auth/callback", base_url=settings().origin,
        query_string={"state": "fixture-correlated-state", "code": "fixture"}).status_code == 400
    assert shared.identity.exchanges == 2


@pytest.mark.parametrize("base", ["http://portal.platform.swutgt.internal", "https://foreign.example"])
def test_shared_auth_rejects_insecure_or_foreign_hosts_without_creating_sessions(shared, base):
    for path in ("/auth/login", "/auth/session", "/administration/api/fixture"):
        assert shared.client.get(path, base_url=base).status_code == 403
    assert not shared.store.records


@pytest.mark.parametrize("headers", [{}, {"Origin": "https://foreign.example"},
    {"Origin": settings().origin}, {"Origin": settings().origin, "X-WaterGuard-CSRF": "incorrect"}])
def test_cookie_writes_and_logout_require_same_origin_csrf_without_losing_session(shared, headers):
    sign_in(shared)
    for path in ("/auth/logout", "/administration/api/fixture", "/cyber-review/api/fixture"):
        assert shared.client.post(path, base_url=settings().origin, headers=headers).status_code == 403
    assert shared.client.get("/auth/session", base_url=settings().origin).json["authenticated"]
    csrf = shared.client.get("/auth/session", base_url=settings().origin).json["csrfToken"]
    assert shared.client.post("/administration/api/fixture", base_url=settings().origin,
        headers={"Origin": settings().origin, "X-WaterGuard-CSRF": csrf}).status_code == 200


def test_expiry_storage_outage_and_wrong_callback_never_restore_access(shared):
    shared.client.get("/auth/login", base_url=settings().origin)
    assert shared.client.get("/auth/callback", base_url=settings().origin,
        query_string={"state": "foreign", "code": "fixture"}).status_code == 400
    assert shared.identity.exchanges == 0
    sign_in(shared)
    shared.store.unavailable = True
    assert shared.client.get("/auth/session", base_url=settings().origin).status_code == 503
    assert shared.client.get("/administration/api/fixture", base_url=settings().origin).status_code == 503
    shared.store.unavailable = False
    shared.clock[0] += 3600
    assert shared.client.get("/auth/session", base_url=settings().origin).json == {"authenticated": False}
    assert shared.client.get("/administration/api/fixture", base_url=settings().origin).json["authorization"] is None


@pytest.mark.parametrize("target", ["https://foreign.example/", "//foreign.example/", "/administration/evil",
    "/?return=https://foreign.example", "/#arbitrary", "/administration/#../../elsewhere",
    "/?runId=bad", "/?runId=11111111-2222-4333-8444-555555555555&runId=11111111-2222-4333-8444-555555555555",
    "/administration/simulation#untrusted", "/administration/simulation?runId=11111111-2222-4333-8444-555555555555"])
def test_open_redirects_and_unsupported_returns_are_rejected(shared, target):
    with pytest.raises(ValueError):
        return_path(target)
    assert shared.client.get("/auth/login", base_url=settings().origin, query_string={"returnTo": target}).status_code == 400
    assert not shared.store.records


@pytest.mark.parametrize("target", ["/administration/simulation",
    "/?runId=11111111-2222-4333-8444-555555555555#process",
    "/?runId=11111111-2222-4333-8444-555555555555#signals"])
def test_shared_login_preserves_exact_simulation_and_selected_portal_run(shared, target):
    sign_in(shared, target)


@pytest.mark.parametrize("target", [
    path + query + ("#" + view if view else "")
    for path, views in [
        ("/", ("", "dashboard", "signals", "evidence", "process", "security", "iq", "knowledge",
               "case", "investigations", "security-review", "main-content")),
        ("/utilities/utility-sync/", ("", "dashboard", "signals", "evidence")),
    ]
    for view in views
    for query in ("", "?runId=11111111-2222-4333-8444-555555555555")
] + ["/administration/simulation?utilityId=" + utility for utility in ("utility-demo-001", "utility-sync")]
  + ["/administration/", "/administration/#publication", "/administration/#procedure-library",
     "/administration/#monitoring-followup/utility-demo-001/11111111-2222-4333-8444-555555555555"])
def test_shared_login_returns_to_current_navigation_without_changing_utility_or_run(shared, target):
    sign_in(shared, target)
    assert shared.identity.exchanges == 1
    assert shared.client.get("/auth/session", base_url=settings().origin).json["authenticated"]


@pytest.mark.parametrize("target", [
    " /#dashboard", "\t/#dashboard", "/#dash\nboard", "/#dashboard\x00", "/#%64ashboard",
    "/%23dashboard", "/%2f%2fforeign.example/", "/\\foreign.example/", "///#dashboard", "/#unknown",
    "/utilities/utility-sync/#process", "/utilities/utility-sync/#investigations",
    "/utilities/utility-sync/#unknown", "/utilities/utility-other/#dashboard",
    "/?%72unId=11111111-2222-4333-8444-555555555555&runId=11111111-2222-4333-8444-555555555555#dashboard",
    "/?runId=%253131111111-2222-4333-8444-555555555555#dashboard",
    "/?runId=#dashboard", "/?utilityId=utility-sync#dashboard",
    "/?runId=11111111-2222-4333-8444-555555555555&utilityId=utility-sync#dashboard",
    "/administration/simulation?utilityId=utility-sync&utilityId=utility-demo-001",
    "/administration/simulation?utilityId=utility-sync&%75tilityId=utility-sync",
    "/administration/simulation?utilityId=utility-other", "/administration/simulation?utilityId=",
    "/administration/simulation?utilityId=utility-sync&runId=11111111-2222-4333-8444-555555555555",
    "/administration/#procedure-library/utility-sync", "/administration/#%70rocedure-library",
    "/administration/?utilityId=utility-sync#procedure-library",
])
def test_login_return_rejects_noncanonical_unknown_or_mixed_scope_destinations(shared, target):
    with pytest.raises(ValueError):
        return_path(target)
    assert shared.client.get("/auth/login", base_url=settings().origin,
                             query_string={"returnTo": target}).status_code == 400
    assert not shared.store.records
    assert shared.identity.exchanges == 0


@pytest.mark.parametrize("query", [
    "returnTo=%2F%23dashboard&returnTo=%2F%23signals",
    "returnTo=%2F%23dashboard&%72eturnTo=%2F%23signals",
    "returnTo=%2F%23dashboard&unexpected=value",
    "returnTo=%252F%2523dashboard",
])
def test_login_rejects_duplicate_or_unknown_outer_parameters_before_starting_auth(shared, query):
    assert shared.client.get("/auth/login?" + query, base_url=settings().origin).status_code == 400
    assert not shared.store.records
    assert shared.identity.exchanges == 0


def test_real_reader_role_validation_is_not_bypassed_by_shared_authentication(portal):
    client, token, _ = portal
    identity, store = Identity(token({"roles": ["Configuration.Administrator"]})), Store()
    session = WorkspaceSession(settings(), store, "fixture-secret", client_factory=lambda: identity)
    session.install(client.application)
    start = client.get("/auth/login", base_url=settings().origin)
    assert start.status_code == 303
    assert client.get("/auth/callback", base_url=settings().origin,
        query_string={"state": "fixture-correlated-state", "code": "fixture"}).status_code == 303
    assert client.get("/auth/session", base_url=settings().origin).json["authenticated"]
    assert client.get("/api/utilities/utility-demo-001/evidence", base_url=settings().origin).status_code == 401
    assert client.get("/auth/session", base_url=settings().origin).json["authenticated"]


def test_private_session_transport_uses_scoped_point_operations_and_conditional_replacement(monkeypatch):
    import json
    from target import workspace_session_store as transport

    calls = []
    key = "a" * 64
    record = {"id": key, "partition": "waterguard", "kind": "session", "_etag": '"one"',
              "csrf": "x" * 43, "expiresAt": 4000}
    class Connection:
        def __init__(self, host, **kwargs):
            assert host == "cosmos-target-fixture.documents.azure.com"
        def connect(self):
            calls.append("private-connect")
        def request(self, method, path, **kwargs):
            self.method = method
            calls.append((method, path, kwargs))
            if method in ("POST", "PUT"):
                record.update(json.loads(kwargs["body"]))
            elif method == "PATCH":
                for operation in json.loads(kwargs["body"])["operations"]:
                    record[operation["path"][1:]] = operation["value"]
        def getresponse(self):
            return SimpleNamespace(status=201 if self.method == "POST" else 200,
                                   read=lambda _: json.dumps(record).encode())
        def close(self):
            calls.append("close")
    monkeypatch.setattr(transport, "PrivateConnection", Connection)
    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fixture-managed-identity-token"))
    store = transport.PrivateSessionStore("https://cosmos-target-fixture.documents.azure.com", credential)
    store.create(record)
    assert store.read(key) == record
    assert store.confirm(record, 1000)["kind"] == "session"
    store.replace(record, {**record, "kind": "exchanging"})
    store.revoke(key, None, login=True)
    requests = [item for item in calls if isinstance(item, tuple)]
    assert [item[0] for item in requests] == ["POST", "GET", "PATCH", "PUT", "PATCH"]
    assert requests[0][1] == "/dbs/target/colls/workspace-sessions/docs"
    assert all(item[1].startswith("/dbs/target/colls/workspace-sessions/docs") for item in requests)
    assert requests[3][2]["headers"]["If-Match"] == '"one"'
    assert requests[2][2]["headers"]["Content-Type"] == "application/json_patch+json"
    condition = json.loads(requests[2][2]["body"])["condition"]
    assert "c.kind = 'session'" in condition and "c.expiresAt > 1000" in condition
    assert record["kind"] == "revoked" and record["accessToken"] is None
    assert all(item[2]["headers"]["x-ms-documentdb-partitionkey"] == '["waterguard"]' for item in requests)
    with pytest.raises(SessionUnavailable, match="revision"):
        store.replace({**record, "_etag": None}, record)
    with pytest.raises(SessionUnavailable, match="scoped"):
        store.operation("DELETE", key)


def test_private_session_store_has_no_public_fallback_or_success_on_cas_conflict(monkeypatch):
    from target import workspace_session_store as transport
    from target.evidence_query import SourceUnavailable

    attempts, replies = [], [412]
    class Connection:
        def __init__(self, *args, **kwargs):
            pass
        def connect(self):
            attempts.append("private-connect")
            if not replies:
                raise SourceUnavailable("fixture public DNS rejected")
        def request(self, *args, **kwargs):
            pass
        def getresponse(self):
            return SimpleNamespace(status=replies.pop(), read=lambda _: pytest.fail("Conflict body is not trusted"))
        def close(self):
            pass
    monkeypatch.setattr(transport, "PrivateConnection", Connection)
    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="fixture-managed-identity-token"))
    store = transport.PrivateSessionStore("https://cosmos-target-fixture.documents.azure.com", credential)
    record = {"id": "a" * 64, "partition": "waterguard", "_etag": '"one"'}
    with pytest.raises(SessionConflict, match="revision conflict"):
        store.replace(record, record)
    with pytest.raises(SessionUnavailable, match="no public fallback"):
        store.read(record["id"])
    assert len(attempts) == 2


def test_primary_predicate_denial_is_not_a_valid_session_and_never_replays_transport(monkeypatch):
    from target import workspace_session_store as transport
    store = transport.PrivateSessionStore("https://cosmos-target-fixture.documents.azure.com", None)
    calls = []
    def denied(*args):
        calls.append(args)
        raise SessionConflict("fixture revoked or expired at primary")
    monkeypatch.setattr(store, "operation", denied)
    assert store.confirm({"id": "a" * 64, "csrf": "x" * 43, "expiresAt": 4000}, 1000) is None
    assert len(calls) == 1
    with pytest.raises(SessionUnavailable, match="correlation"):
        store.confirm({"id": "a" * 64, "csrf": "' or 1=1", "expiresAt": 4000}, 1000)
    assert len(calls) == 1
    with pytest.raises(SessionConflict):
        store.revoke("a" * 64, "x" * 43)
    assert len(calls) == 2 and calls[-1][0:2] == ("PATCH", "a" * 64)
    assert calls[-1][2]["condition"] == f"from c where c.kind != 'session' or c.csrf = '{'x' * 43}'"
