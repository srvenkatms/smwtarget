"""Administrator-only fixed probe transport, run with Azure CLI's Python."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.request import urlopen

SUB = "cdc3a3af-3639-47eb-89d6-31497f8b169f"
TENANT = "bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf"
GROUP, APP = "rg-swutgt-platform", "ca-swutgt-evidence"


def az(*args):
    reply = subprocess.run([sys.executable, "-m", "azure.cli", *args, "--subscription", SUB,
                            "--only-show-errors", "-o", "json"], capture_output=True, text=True, timeout=120)
    if reply.returncode:
        raise RuntimeError("Scoped Azure operation failed: " + reply.stderr[-2000:])
    return json.loads(reply.stdout)


def main():
    from azure.cli.core import get_default_cli
    from azure.cli.core._profile import Profile
    from azure.cli.command_modules.containerapp._ssh_utils import ContainerAppClient, WebSocketConnection
    from azure.cli.command_modules.containerapp.custom import read_ssh
    import websocket

    request = json.load(sys.stdin)
    if request["operation"] not in ("inspect", "assess", "followup-read", "followup-diagnose", "followup-recover", "followup-correct", "followup-repair", "followup-finalize",
                                   "followup-run", "followup-notify"):
        raise ValueError("Only fixed inspection, assessment or existing-case follow-up operations are admitted")
    if request["operation"].startswith("followup-") and request.get("caseId") != "e9b29284-9750-5e46-8af0-ae1f841fc9d9":
        raise ValueError("Only the previously created low-chlorine case is admitted; never machine-submit human review")
    account = Profile(cli_ctx=get_default_cli()).get_subscription(SUB)
    if account["id"] != SUB or account["tenantId"] != TENANT:
        raise ValueError("Exact Target tenant/subscription required")
    app = az("containerapp", "show", "-g", GROUP, "-n", APP)
    props = app["properties"]
    revision = props["latestReadyRevisionName"]
    if (props["latestRevisionName"] != revision or props["provisioningState"] != "Succeeded"
            or props["template"]["containers"][0]["image"] != request["image"]):
        raise RuntimeError("The inspected ready runtime changed; do not replay the operation")
    origin = next(e["value"] for e in props["template"]["containers"][0]["env"]
                  if e["name"] == "EVIDENCE_PORTAL_ORIGIN")
    with urlopen(origin + "/", timeout=90):
        pass
    replicas = az("containerapp", "replica", "list", "-g", GROUP, "-n", APP, "--revision", revision)
    if len(replicas) != 1 or not replicas[0]["properties"]["containers"][0]["ready"]:
        raise RuntimeError("Exactly one ready private app replica required")
    replica = replicas[0]["name"]
    cmd = SimpleNamespace(cli_ctx=get_default_cli())
    endpoint = (f"https://westus3.azurecontainerapps.dev/subscriptions/{SUB}/resourceGroups/{GROUP}"
                f"/containerApps/{APP}/revisions/{revision}/replicas/{replica}/containers/evidence/logstream")
    url = WebSocketConnection._get_url(SimpleNamespace(_logstream_endpoint=endpoint), cmd,
                                      GROUP, APP, revision, replica, "evidence", "sh")
    token = ContainerAppClient.get_auth_token(cmd, GROUP, APP)["properties"]["token"]
    protocol = read_ssh.__globals__
    channel = websocket.WebSocket(enable_multithread=True)
    transcript = ""

    def receive():
        nonlocal transcript
        try:
            packet = channel.recv()
        except websocket.WebSocketTimeoutException:
            return
        if not packet:
            raise RuntimeError("Diagnostic channel closed before result confirmation")
        raw = packet if isinstance(packet, bytes) else packet.encode()
        if raw[0] == protocol["SSH_PROXY_ERROR"]:
            raise RuntimeError("Administrator diagnostic connection rejected")
        if (raw[0] == protocol["SSH_PROXY_FORWARD"] and len(raw) > 1
                and raw[1] in (protocol["SSH_CLUSTER_STDOUT"], protocol["SSH_CLUSTER_STDERR"])):
            transcript += raw[2:].decode()
            if len(transcript) > 2_000_000:
                raise RuntimeError("Diagnostic response exceeds bound")

    source = (Path(__file__).with_name("installed_probe.py")).read_text()
    def literal(raw):
        value = base64.b64encode(raw).decode()
        return "(\n" + "\n".join(repr(value[i:i + 600]) for i in range(0, len(value), 600)) + "\n)"

    encoded = literal(source.encode())
    arguments = literal(json.dumps(request).encode())
    code = (
        "import base64,json,traceback\n"
        f"exec(compile(base64.b64decode({encoded}),'<external-test-probe>','exec'))\n"
        "try:\n"
        f" result=execute(json.loads(base64.b64decode({arguments})))\n"
        " print('\\nTARGET_TEST_RESULT='+json.dumps({'ok':True,'value':result}),flush=True)\n"
        "except Exception as error:\n"
        " print('\\nTARGET_TEST_RESULT='+json.dumps({'ok':False,'errorType':type(error).__name__,"
        "'message':str(error)[:2000]}),flush=True)\n"
    )
    program = "python - <<'TARGET_TEST_PROBE'\n" + code + "\nTARGET_TEST_PROBE\nexit\n"
    try:
        channel.connect(url, header=["Authorization: Bearer " + token], timeout=10)
        del token
        protocol["_resize_terminal"](SimpleNamespace(is_connected=True, send=channel.send))
        channel.send(b"\x00\x00stty -echo;printf '\\nTARGET_TEST_READY\\n'\n")
        deadline = time.monotonic() + 45
        while re.search(r"(?:^|\n)TARGET_TEST_READY\r?\n", transcript) is None:
            if time.monotonic() > deadline:
                raise RuntimeError("Diagnostic channel was not admitted")
            receive()
        # Keep terminal input lines below the pseudo-terminal canonical-line limit.
        payload = program.encode()
        for offset in range(0, len(payload), 128):
            channel.send(b"\x00\x00" + payload[offset:offset + 128])
            time.sleep(.02)
        deadline = time.monotonic() + (900 if request["operation"] == "followup-run"
                                      else 480 if request.get("scenario") == "concern" else 240)
        match = None
        while match is None:
            if time.monotonic() > deadline:
                raise RuntimeError("Assessment result uncertain; do not repeat automatically")
            receive()
            match = re.search(r"(?:^|\n)TARGET_TEST_RESULT=(\{[^\n]+\})\r?\n", transcript)
        result = json.loads(match[1])
        result["revision"] = revision
        print(json.dumps(result), flush=True)
    finally:
        channel.close()


if __name__ == "__main__":
    main()
