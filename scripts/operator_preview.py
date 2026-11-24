"""Capture the deployed public HMI page over verified private TLS; never signs in."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import ssl
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, build_opener
import uuid


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def guest(config):
    if config["role"] != "hmi":
        raise ValueError("Only the exact HMI host may capture its public page")
    context = ssl.create_default_context(cafile="/opt/target/secrets/ca.pem")
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    with opener.open("https://10.50.2.4/", timeout=10) as response:
        if response.status != 200:
            raise RuntimeError("Deployed HMI public page did not return HTTP 200")
        body = response.read(2601)
    if len(body) > 2600 or b"<h1>Local operator HMI</h1>" not in body:
        raise ValueError("Unexpected or oversized deployed HMI page; no captured UI claimed")
    return {"verifiedTls": True, "url": "https://10.50.2.4/",
            "capturedAt": datetime.now(timezone.utc).isoformat(),
            "htmlBase64": base64.b64encode(body).decode(),
            "htmlSha256": hashlib.sha256(body).hexdigest(), "humanSignInVerified": False}


def inert_page(body):
    text = body.decode("utf-8")
    text = re.sub(r"<script\b[^>]*>.*?</script\s*>", "", text, flags=re.I | re.S)
    text = re.sub(r'\s+on[a-z]+="[^"]*"', "", text, flags=re.I)
    text = re.sub(r"<(input|select|button)\b", r"<\1 disabled", text, flags=re.I)
    banner = ('<aside style="font:14px system-ui;padding:14px;background:#fff4ce;border:1px solid #cda434">'
              '<strong>Captured deployed HMI — not a live control session.</strong><br>'
              'The page below was fetched from https://10.50.2.4/ with verified private TLS. '
              'Inputs are disabled; this preview sends no credentials or plant commands. '
              'Live operation requires your approved VPN and Windows desktop sign-in.</aside>')
    return text.replace("<h1>", banner + "<h1>", 1)


def capture():
    import lifecycle
    import site_activation
    lifecycle.context()
    group = lifecycle.az("group", "show", "--name", lifecycle.GROUPS[0])
    lifecycle.assert_owned(group)
    site_activation.intended_vm({"approvalReference": group["tags"]["approval"]}, "hmi")
    reference = "ui-" + uuid.uuid4().hex[:12]
    lifecycle.az("deployment", "group", "create", "--resource-group", lifecycle.GROUPS[0],
        "--name", reference, "--template-file", str(lifecycle.bicep_template("site-command")),
        "--parameters", "location=westus3", "vmName=vm-tgt-hmi", "operation=preview-hmi", f"runReference={reference}")
    result = lifecycle.az("vm", "run-command", "show", "--resource-group", lifecycle.GROUPS[0],
        "--vm-name", "vm-tgt-hmi", "--name", f"target-preview-hmi-{reference}", "--expand", "instanceView")
    view = result["instanceView"]
    if view.get("executionState") != "Succeeded" or view.get("exitCode") != 0:
        raise RuntimeError("Deployed HMI capture failed; no preview substituted")
    report = json.loads(view["output"])
    body = base64.b64decode(report["htmlBase64"], validate=True)
    if (report.get("verifiedTls") is not True or report.get("humanSignInVerified") is not False
            or report.get("url") != "https://10.50.2.4/"
            or hashlib.sha256(body).hexdigest() != report["htmlSha256"]):
        raise ValueError("Live capture integrity or TLS proof invalid")
    target = lifecycle.ROOT / ".local" / "hmi-preview.html"
    target.write_text(inert_page(body), encoding="utf-8")
    report.pop("htmlBase64")
    report["previewUrl"] = target.as_uri()
    (target.parent / "hmi-preview-receipt.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    args = parser.parse_args()
    if args.guest:
        print(json.dumps(guest(json.loads(Path("/opt/target/config.json").read_text()))))
    else:
        capture()
