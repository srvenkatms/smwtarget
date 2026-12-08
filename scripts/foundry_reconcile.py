"""IaC deployment-script entry point: reconcile only the Target prompt-agent definition."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def reconcile(endpoint, manifest, token, *, request=None):
    def invoke(method, path, body=None):
        req = Request(endpoint + path, method=method, data=json.dumps(body).encode() if body else None,
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urlopen(req, timeout=60) as reply:
            return json.load(reply)
    invoke = request or invoke
    expected = manifest["definition"]
    digest = hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    name = manifest["name"]
    if name != "target-monitoring" or expected["kind"] != "prompt" or expected["tools"] != []:
        raise ValueError("Only the tool-free Target prompt agent is managed by this deployment")
    try:
        existing = invoke("GET", f"/agents/{name}/versions?api-version=v1&limit=100")
    except HTTPError as error:
        if error.code != 404:
            raise
        existing = {"data": []}
    if existing.get("has_more"):
        raise RuntimeError("Agent history pagination requires explicit review")
    for version in existing["data"]:
        if version.get("metadata", {}).get("managedBy") != "smwtarget":
            raise RuntimeError("Never adopt or overwrite an unmanaged Foundry agent")
        if (version["metadata"].get("definitionSha256") == digest
                and version["definition"] == expected):
            return {"name": name, "version": version["version"], "definitionSha256": digest, "changed": False}
    created = invoke("POST", f"/agents/{name}/versions?api-version=v1", {
        "description": manifest["description"], "definition": expected,
        "metadata": {"managedBy": "smwtarget", "definitionSha256": digest},
    })
    if created["definition"] != expected:
        raise RuntimeError("Agent definition readback differs")
    return {"name": name, "version": created["version"], "definitionSha256": digest, "changed": True}


if __name__ == "__main__":
    endpoint = os.environ["PROJECT_ENDPOINT"]
    manifest = json.loads(base64.b64decode(os.environ["AGENT_MANIFEST"]))
    for attempt in range(12):
        auth = subprocess.check_output(
            ["az", "account", "get-access-token", "--resource", "https://ai.azure.com", "-o", "json"], text=True)
        try:
            result = reconcile(endpoint, manifest, json.loads(auth)["accessToken"])
            break
        except HTTPError as error:
            if error.code != 403 or attempt == 11:
                raise
            time.sleep(15)
    Path(os.environ["AZ_SCRIPTS_OUTPUT_PATH"]).write_text(json.dumps(result))
