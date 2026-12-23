"""IaC deployment-script entry point: reconcile only the Target prompt-agent definition."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def reconcile(endpoint, manifest, token, *, request=None):
    if manifest.get("interface") == "microsoft-decision-v1":
        raise ValueError("Decision policy is packaged with the application, never published as a prompt agent")
    def invoke(method, path, body=None):
        req = Request(endpoint + path, method=method, data=json.dumps(body).encode() if body else None,
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urlopen(req, timeout=60) as reply:
            return json.load(reply)
    invoke = request or invoke
    expected = manifest["definition"]
    digest = hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    name = manifest["name"]
    tools = expected["tools"]
    monitoring_read = (
        name in ("target-monitoring", "target-plant-assessment") and isinstance(tools, list) and len(tools) == 1
        and isinstance(tools[0], dict)
        and set(tools[0]) == {"type", "name", "description", "strict", "parameters"}
        and tools[0]["type"] == "function" and tools[0]["name"] == "utility_iq_read"
        and tools[0]["strict"] is True
        and isinstance(tools[0]["parameters"], dict)
        and tools[0]["parameters"].get("additionalProperties") is False
        and set(tools[0]["parameters"].get("properties", {}))
        == {"sourceFamilies", "windowStart", "windowEnd"}
        and tools[0]["parameters"].get("required") == ["sourceFamilies", "windowStart", "windowEnd"]
    )
    if name not in ("target-monitoring", "target-plant-assessment", "target-cyber-impact", "target-operator-coach",
                    "target-response-coordinator", "target-exposure-assessor") or expected["kind"] != "prompt" or not (tools == [] or monitoring_read):
        raise ValueError("Only Target prompt agents with no tools or the bounded read-only IQ function are managed")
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


def smoke(endpoint, version, token, *, citation_encoding="original-id"):
    """Three synthetic deployment checks; no utility reads, cases or notifications."""
    if citation_encoding not in ("original-id", "observation-index-v1"):
        raise ValueError("An explicit supported citation encoding is required")
    now = datetime.now(timezone.utc)
    receipts = []
    for label, value, outcome in (("concern", 98, "potential-concern"),
                                  ("normal", 50, "no-concern"), ("missing", None, "insufficient-evidence")):
        packet = {
            "fixtureOnly": True, "simulation": True,
            "fixtureNotice": "Synthetic deployment evaluation, not live utility evidence or a production approval.",
            "configuration": {"utilityId": "utility-demo-001",
                "assets": [{"id": "fixture-tank", "type": "Tank",
                            "limits": [{"tag": "TankLevelPct", "unit": "%", "minimum": 10, "maximum": 90}]}],
                "monitoring": {"freshnessSeconds": 300, "trendMinutes": 15, "maintenanceNote": ""},
                "playbooks": []},
            "evaluation": {"evaluatedAt": now.isoformat(), "windowEnd": now.isoformat(),
                "windowStart": (now - timedelta(minutes=15)).isoformat(),
                "context": {"status": "reviewed", "version": "fixture"},
                "evidenceStatus": "unavailable" if value is None else "complete",
                "observations": [] if value is None else [{
                    "id": "fixture-reading", "assetId": "fixture-tank", "tag": "TankLevelPct",
                    "unit": "%", "value": value, "quality": "good",
                    "observedAt": (now - timedelta(seconds=10)).isoformat()}]},
            "relationships": [], "knowledge": [],
        }
        if citation_encoding == "observation-index-v1":
            packet["citationEncoding"] = {
                "format": citation_encoding, "source": "evaluation.observations",
                "count": len(packet["evaluation"]["observations"]),
                "meaning": "evidenceIds contains r0 for the first source row, r1 for the second, etc.",
            }
        body = {"agent_reference": {"type": "agent_reference", "name": "target-monitoring", "version": version},
                "input": [{"role": "user", "content": json.dumps(packet)}], "store": False,
                "max_output_tokens": 400, "tool_choice": "none"}
        request = Request(endpoint + "/openai/v1/responses", method="POST",
                          data=json.dumps(body).encode(), headers={
                              "Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=90) as reply:
                raw = reply.read(64001)
        except HTTPError as error:
            raw = error.read(8193)
            if len(raw) > 8192:
                raise RuntimeError(f"Deployment model request rejected: HTTP {error.code}, oversized diagnostic") from None
            diagnostic = json.loads(raw).get("error", {})
            raise RuntimeError("Deployment model request rejected: " + json.dumps({
                key: str(diagnostic.get(key, ""))[:1600] for key in ("code", "param", "message")
            })) from None
        if len(raw) > 64000:
            raise RuntimeError("Deployment smoke response exceeded bound")
        response = json.loads(raw)
        output = response["output"]
        if (response["status"] != "completed" or len(output) != 1
                or output[0]["type"] != "message" or output[0]["role"] != "assistant"
                or len(output[0]["content"]) != 1 or output[0]["content"][0]["type"] != "output_text"):
            raise RuntimeError("Deployment smoke did not return one assistant result")
        result = json.loads(output[0]["content"][0]["text"])
        if (set(result) != {"outcome", "severity", "summary", "evidenceIds"} or result["outcome"] != outcome
                or any(reference != ("r0" if citation_encoding == "observation-index-v1" else "fixture-reading")
                       for reference in result["evidenceIds"])
                or value is None and result["evidenceIds"]
                or outcome != "insufficient-evidence" and not result["evidenceIds"]
                or outcome != "potential-concern" and result["severity"] != "none"):
            raise RuntimeError("Synthetic agent outcome/citation acceptance failed")
        receipts.append({"fixture": label, "outcome": result["outcome"], "responseId": response["id"]})
    return {"fixtureOnly": True, "results": receipts, "liveUtilityAcceptance": False}


if __name__ == "__main__":
    signal.alarm(900)
    if os.environ.get("MANAGED_IDENTITY_CLIENT_ID"):
        subprocess.check_call(["az", "login", "--identity", "--client-id",
                               os.environ["MANAGED_IDENTITY_CLIENT_ID"],
                               "--allow-no-subscriptions", "--output", "none"])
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
    print("TARGET_AGENT_DEFINITION=" + json.dumps(result, sort_keys=True), flush=True)
    result["smoke"] = (smoke(endpoint, result["version"], json.loads(auth)["accessToken"],
                             citation_encoding=manifest.get("citationEncoding", "original-id"))
                       if manifest["name"] == "target-monitoring" else {
                           "performed": False,
                           "reason": "Impact/coaching requires separately admitted case evidence and approved context.",
                           "liveUtilityAcceptance": False,
                       })
    Path(os.environ["AZ_SCRIPTS_OUTPUT_PATH"]).write_text(json.dumps(result))
    print("TARGET_AGENT_RECEIPT=" + json.dumps(result, sort_keys=True))
