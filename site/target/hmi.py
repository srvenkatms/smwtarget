"""Named local operator sessions; TLS termination is mandatory at gunicorn."""
import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from datetime import timedelta

from flask import Flask, abort, g, jsonify, request, session
from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException
from werkzeug.security import check_password_hash

from .collector import event
from .registers import MAP, READ_COUNT, SETPOINTS, encode, from_block

app = Flask(__name__)
app.secret_key = os.environ["HMI_SESSION_KEY"]
if len(app.secret_key) < 32:
    raise ValueError("HMI session key must be at least 32 characters")
USERS = json.loads(os.environ["HMI_USERS"])
if not USERS:
    raise ValueError("At least one named operator is required")
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=timedelta(minutes=15))


def audit(status):
    body = event("hmi", "hmi-audit", {
        "actor": session.get("user", "unauthenticated"), "session": session.get("id"),
        "path": request.path, "method": request.method, "result": status,
        "source": request.remote_addr, "requestId": g.request_id,
        "action": getattr(g, "action", None)})
    with sqlite3.connect(os.environ.get("HMI_AUDIT_DB", "/data/audit.db")) as db:
        db.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, body TEXT)")
        if db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] >= 100000:
            raise RuntimeError("HMI audit store full; export/archive required before more actions")
        db.execute("INSERT INTO audit(body) VALUES (?)", (json.dumps(body),))


@app.before_request
def authorize():
    g.request_id = str(uuid.uuid4())
    if not request.is_secure:
        abort(403, "TLS required")
    if request.path == "/audit":
        # Separate mTLS listener only; main listener is denied by this header-free peer check.
        if request.environ.get("SSL_CLIENT_VERIFY") != "SUCCESS":
            abort(403, "A verified collector client certificate is required")
        return
    if request.path not in ("/", "/session", "/login") and not session.get("user"):
        abort(401)
    if session.get("expires", 0) < time.time() and session.get("user"):
        session.clear()
        abort(401, "Session expired")
    if request.method == "POST":
        if request.headers.get("Origin") != request.host_url.rstrip("/"):
            abort(403, "Same-origin action required")
        if not session.get("csrf") or not secrets.compare_digest(
                request.headers.get("X-CSRF", ""), session["csrf"]):
            abort(403, "CSRF token required")


@app.after_request
def record(response):
    if request.path != "/audit" and (request.method == "POST" or response.status_code >= 400):
        audit(response.status_code)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/session")
def session_info():
    session.setdefault("csrf", secrets.token_urlsafe(32))
    return jsonify(user=session.get("user"), csrf=session["csrf"], mfa=False)


@app.post("/login")
def login():
    body = request.get_json()
    if not isinstance(body, dict) or set(body) != {"user", "password"}:
        abort(400)
    user, password = body["user"], body["password"]
    if not isinstance(user, str) or not isinstance(password, str) or len(password) > 256 or len(user) > 128:
        abort(400)
    g.action = {"operation": "sign-in", "attemptedUser": user}
    if user not in USERS or not check_password_hash(USERS[user], password):
        abort(401)
    session.clear()
    session.update(user=user, id=str(uuid.uuid4()), csrf=secrets.token_urlsafe(32),
                   expires=time.time() + 900)
    session.permanent = True
    return session_info()


@app.post("/logout")
def logout():
    g.action = {"actor": session.get("user"), "operation": "logout"}
    session.clear()
    return jsonify(loggedOut=True)


def plc():
    client = ModbusTcpClient(os.environ["PLC_HOST"], port=502, timeout=3, retries=0)
    if not client.connect():
        raise ConnectionError("Local PLC unavailable")
    return client


@app.errorhandler(ConnectionError)
@app.errorhandler(ModbusException)
def plc_error(error):
    logging.exception("HMI local equipment operation failed")
    return jsonify(error=str(error)), 503


@app.get("/values")
def values():
    with plc() as client:
        response = client.read_holding_registers(0, count=READ_COUNT)
        if response.isError():
            raise ConnectionError(str(response))
        return jsonify(from_block(response.registers))


@app.post("/setpoint")
def setpoint():
    body = request.get_json()
    if not isinstance(body, dict) or set(body) != {"tag", "value"}:
        abort(400)
    tag = body["tag"]
    if not isinstance(tag, str) or tag not in SETPOINTS or isinstance(body["value"], bool):
        abort(400)
    try:
        value = float(body["value"])
        word = encode(value)
    except (ValueError, TypeError):
        abort(400)
    bounds = (5, 95) if tag in SETPOINTS[:2] else (0, 5) if tag == "ClDoseSetpoint" else (0, 1)
    if not bounds[0] <= value <= bounds[1] or (tag in ("Mode", "PumpOverride") and value not in (0, 1)):
        abort(400)
    g.action = {"tag": tag, "value": value}
    # Persist intent before the write; a crash cannot create an unaudited command.
    audit("intent")
    with plc() as client:
        result = client.write_register(MAP[tag], word)
        if result.isError():
            raise ConnectionError(str(result))
    return jsonify(written=True, requestId=g.request_id)


@app.get("/audit")
def audits():
    try:
        after = int(request.args.get("after", "0"))
        if after < 0:
            raise ValueError("Negative cursor")
    except ValueError:
        abort(400, "Invalid audit cursor")
    with sqlite3.connect(os.environ.get("HMI_AUDIT_DB", "/data/audit.db")) as db:
        db.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, body TEXT)")
        rows = db.execute("SELECT id,body FROM audit WHERE id>? ORDER BY id LIMIT 500", (after,)).fetchall()
        return jsonify(events=[json.loads(row[1]) for row in rows], cursor=rows[-1][0] if rows else after)


@app.get("/")
def index():
    return """<!doctype html><title>Target local HMI</title><h1>Local operator HMI</h1>
<label>User <input id=u></label><label>Password <input id=p type=password></label>
<button onclick="login()">Sign in</button><button onclick="refresh()">Refresh</button>
<pre id=values></pre><label>Tag <select id=t><option>PumpLowSetpoint</option>
<option>PumpHighSetpoint</option><option>ClDoseSetpoint</option><option>PumpOverride</option>
<option>Mode</option></select></label><input id=v type=number step=.01>
<button onclick="setpoint()">Apply local command</button><pre id=result></pre>
<script>
let csrf;
async function call(path, body) {
 const r=await fetch(path,{method:body?'POST':'GET',headers:{
 'Content-Type':'application/json','X-CSRF':csrf||''},body:body?JSON.stringify(body):undefined});
 const text=await r.text(); if(!r.ok)throw Error(text); return JSON.parse(text);
}
async function login(){try{csrf=(await call('/session')).csrf;
 csrf=(await call('/login',{user:u.value,password:p.value})).csrf;p.value='';await refresh();}
 catch(e){result.textContent=e.message;}}
async function refresh(){try{values.textContent=JSON.stringify(await call('/values'),null,2);}
 catch(e){result.textContent=e.message;}}
async function setpoint(){try{result.textContent=JSON.stringify(await call('/setpoint',
 {tag:t.value,value:Number(v.value)}));await refresh();}catch(e){result.textContent=e.message;}}
</script>"""
