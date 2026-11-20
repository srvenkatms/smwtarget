"""Owner-browser manifest registration with local-only protected key handling."""
import argparse
import base64
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parents[1]
REPO = "srvenkatms/smwtarget"
REPO_ID = 1464531534
OWNER_ID = 66653353
PERMISSIONS = {"administration": "write", "metadata": "read"}
BACKUP = ROOT / ".local" / "authentication" / "runner-app.dpapi"


def command(args, value=None):
    executable = shutil.which(args[0])
    if not executable:
        raise RuntimeError(f"Required setup tool missing: {args[0]}")
    result = subprocess.run([executable, *args[1:]], input=value, text=True,
                            capture_output=True, cwd=ROOT, check=False)
    if result.returncode:
        raise RuntimeError(f"Setup tool failed ({result.returncode}); sensitive output suppressed")
    return result.stdout


def protected_record(value=None):
    if os.name != "nt":
        raise RuntimeError("This setup requires Windows CurrentUser DPAPI")
    BACKUP.parent.mkdir(parents=True, exist_ok=True)
    # Plaintext is sent through stdin/stdout pipes only, never process arguments.
    prefix = ("Add-Type -AssemblyName System.Security; "
              "$p=$env:TARGET_APP_RECOVERY; "
              "$e=[Text.Encoding]::UTF8.GetBytes('smwtarget:1464531534:runner-app-v1'); ")
    if value is not None:
        if BACKUP.exists():
            raise RuntimeError("App recovery record already exists; refusing replacement")
        script = prefix + (
            "$b=[Text.Encoding]::UTF8.GetBytes([Console]::In.ReadToEnd()); "
            "$c=[Security.Cryptography.ProtectedData]::Protect($b,$e,'CurrentUser'); "
            "$f=[IO.File]::Open($p,'CreateNew','Write'); "
            "try{$f.Write($c,0,$c.Length)}finally{$f.Dispose()}")
    else:
        script = prefix + (
            "$b=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($p),$e,'CurrentUser'); "
            "[Console]::Out.Write([Text.Encoding]::UTF8.GetString($b))")
    start = shutil.which("pwsh")
    if not start:
        raise RuntimeError("PowerShell 7 is required for encrypted key recovery")
    result = subprocess.run([start, "-NoProfile", "-NonInteractive", "-Command", script],
                            input=json.dumps(value) if value is not None else None,
                            text=True, capture_output=True, check=False,
                            env={**os.environ, "TARGET_APP_RECOVERY": str(BACKUP)})
    if result.returncode:
        raise RuntimeError("App key encryption/recovery failed; sensitive output suppressed")
    return json.loads(result.stdout) if value is None else None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError("Unexpected GitHub API redirect; credential forwarding refused")


def github(method, path, token=None, body=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "smwtarget-owner-bootstrap",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else b"" if method == "POST" else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request("https://api.github.com" + path, data=data, method=method, headers=headers)
    try:
        with build_opener(NoRedirect).open(request, timeout=30) as response:
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise RuntimeError("GitHub API response exceeded the setup bound")
            return json.loads(raw) if raw else None
    except OSError as error:
        raise RuntimeError(f"GitHub setup API failed (HTTP {getattr(error, 'code', 'unavailable')}); sensitive URL/output suppressed") from None


def validate_app(app):
    if (type(app.get("id")) is not int or app["id"] <= 0
            or app.get("owner", {}).get("id") != OWNER_ID
            or app.get("permissions") != PERMISSIONS
            or app.get("events") != []
            or not re.fullmatch(r"[a-z0-9-]{1,100}", app.get("slug", ""))
            or "PRIVATE KEY" not in app.get("pem", "")):
        raise ValueError("Created App does not match the owner, key or minimal permission requirements")
    return app


def jwt(app):
    def encode(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    now = int(time.time())
    header = encode(b'{"alg":"RS256","typ":"JWT"}')
    payload = encode(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app["id"])}).encode())
    message = header + b"." + payload
    key = serialization.load_pem_private_key(app["pem"].encode(), password=None)
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return (message + b"." + encode(signature)).decode()


def validate_installation(installations):
    if (not isinstance(installations, list) or len(installations) != 1
            or installations[0].get("account", {}).get("id") != OWNER_ID
            or installations[0].get("repository_selection") != "selected"
            or installations[0].get("permissions") != PERMISSIONS
            or installations[0].get("suspended_at") is not None):
        raise ValueError("Install the private App on the owner account using Only select repositories: smwtarget")
    return installations[0]["id"]


def finish(app):
    installation = validate_installation(github("GET", "/app/installations?per_page=100", jwt(app)))
    inventory_token = github("POST", f"/app/installations/{installation}/access_tokens", jwt(app), {
        "permissions": {"metadata": "read"}})["token"]
    try:
        repositories = github("GET", "/installation/repositories?per_page=100", inventory_token)
        if (repositories.get("total_count") != 1
                or [repo.get("id") for repo in repositories.get("repositories", [])] != [REPO_ID]):
            raise ValueError("The actual App installation must select only the Target repository")
    finally:
        github("DELETE", "/installation/token", inventory_token)
    token = github("POST", f"/app/installations/{installation}/access_tokens", jwt(app), {
        "repository_ids": [REPO_ID], "permissions": PERMISSIONS})["token"]
    try:
        repositories = github("GET", "/installation/repositories?per_page=100", token)
        if (repositories.get("total_count") != 1
                or [repo.get("id") for repo in repositories.get("repositories", [])] != [REPO_ID]):
            raise ValueError("Installation token is not restricted to the exact Target repository")
        inventory = github("GET", f"/repos/{REPO}/actions/runners?per_page=1", token)
        if not isinstance(inventory.get("runners"), list):
            raise ValueError("App cannot read the actual self-hosted runner inventory")
    finally:
        github("DELETE", "/installation/token", token)
    variables = json.loads(command(["gh", "variable", "list", "--repo", REPO, "--json", "name,value"]))
    previous = [entry["value"] for entry in variables if entry["name"] == "TARGET_RUNNER_APP_ID"]
    if previous and previous != [str(app["id"])]:
        raise ValueError("Another runner App ID is configured; refusing replacement")
    existing = json.loads(command(["gh", "secret", "list", "--repo", REPO, "--json", "name"]))
    if "TARGET_RUNNER_APP_KEY" not in {entry["name"] for entry in existing}:
        command(["gh", "secret", "set", "TARGET_RUNNER_APP_KEY", "--repo", REPO], app["pem"])
    else:
        raise ValueError("Runner App key already exists; refusing implicit rotation or an unverified equality claim")
    command(["gh", "variable", "set", "TARGET_RUNNER_APP_ID", "--repo", REPO], str(app["id"]))
    print(f"Configured dedicated App {app['slug']} (ID {app['id']}); exact selected repository and runner access verified.", flush=True)


def callback_code(query, state):
    if len(query.get("state", [])) != 1 or not hmac.compare_digest(query["state"][0], state):
        raise ValueError("Invalid browser callback state")
    codes = query.get("code", [])
    if len(codes) != 1 or not re.fullmatch(r"[a-f0-9]{40}", codes[0]):
        raise ValueError("Invalid one-time App manifest code")
    return codes[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    account = json.loads(command(["gh", "api", "user"]))
    repo = json.loads(command(["gh", "api", f"repos/{REPO}"]))
    if account.get("id") != OWNER_ID or repo.get("id") != REPO_ID or not repo.get("private") or not repo.get("permissions", {}).get("admin"):
        raise RuntimeError("Expected Target repository owner/admin account")
    state = secrets.token_urlsafe(32)
    app = validate_app(protected_record()) if BACKUP.exists() else None
    complete = False

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *args):
            pass

        def page(self, text, status=200):
            raw = ("<!doctype html><meta charset=utf-8><title>Target runner App setup</title>" + text).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; form-action https://github.com; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            nonlocal app, complete
            if self.headers.get("Host") != host:
                return self.page("Invalid local Host header.", 403)
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            try:
                if url.path == "/callback":
                    if app is not None:
                        raise ValueError("An App is already registered; no duplicate conversion attempted")
                    code = callback_code(query, state)
                    candidate = github("POST", f"/app-manifests/{code}/conversions")
                    # Preserve recovery before validation/publication; never lose a newly created key.
                    protected_record({
                        **{key: candidate.get(key) for key in ("id", "slug", "permissions", "events", "pem")},
                        "owner": {"id": candidate.get("owner", {}).get("id")},
                    })
                    app = validate_app(protected_record())
                elif url.path == "/installed":
                    if (len(query.get("state", [])) != 1
                            or not hmac.compare_digest(query["state"][0], state) or app is None):
                        raise ValueError("Invalid installation callback")
                    finish(app)
                    complete = True
                    return self.page("<h1>Runner App configured</h1><p>Key protected locally and stored in Target repository secrets. No lab deployed.</p>")
                elif self.path != "/" + state:
                    return self.page("Not found.", 404)
                if app is not None:
                    return self.page("<h1>Install the Target runner App</h1><p>Choose Only select repositories, then smwtarget.</p>"
                                     f'<a href="https://github.com/apps/{app["slug"]}/installations/new">Install private App</a> '
                                     f'<a href="/installed?{urlencode({"state": state})}">Verify installation and configure credentials</a>')
                manifest = {
                    "name": "smwtarget-runner-srvenkatms", "url": "https://github.com/srvenkatms",
                    "description": "Dedicated temporary runner registration for srvenkatms/smwtarget",
                    "public": False, "hook_attributes": {
                        "active": False, "url": "https://github.com/srvenkatms/smwtarget"},
                    "default_permissions": {"administration": "write"}, "default_events": [],
                    "request_oauth_on_install": False,
                    "redirect_url": f"http://{host}/callback",
                    "setup_url": f"http://{host}/installed?{urlencode({'state': state})}",
                }
                self.page("<h1>Create the private Target runner App</h1><p>Owner-only, Administration write, no webhooks or user OAuth.</p>"
                          f'<form method="post" action="https://github.com/settings/apps/new?{urlencode({"state": state})}">'
                          f'<input type="hidden" name="manifest" value="{html.escape(json.dumps(manifest), quote=True)}">'
                          '<button type="submit">Review App registration on GitHub</button></form>')
            except (ValueError, KeyError, OSError, RuntimeError) as error:
                print(f"BLOCKED: {error}. Encrypted recovery retained if created.", flush=True)
                self.page("Setup blocked. Check the owner/repository selection and local terminal. No sensitive details are shown.", 400)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        host = f"127.0.0.1:{server.server_port}"
        server.timeout = 1
        deadline = time.monotonic() + args.timeout
        print(f"Owner setup page: http://{host}/{state}", flush=True)
        while not complete and time.monotonic() < deadline:
            server.handle_request()
    if not complete:
        raise RuntimeError("Owner setup timed out; no background listener remains. Resume to use any encrypted App record.")


if __name__ == "__main__":
    main()
