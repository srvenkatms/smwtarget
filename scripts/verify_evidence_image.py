"""Check the real cloud listener in a resource-limited, disconnected container."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

from runner import archive_hash


def archive_config_id(path, expected_sha, build_image_id):
    archive_hash(path, expected_sha)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", build_image_id):
        raise ValueError("Exact successful build's tested image ID required")
    with tarfile.open(path) as archive:
        def metadata(name):
            member = archive.getmember(name)
            if not member.isfile() or not 0 < member.size <= 1024 * 1024:
                raise ValueError("Image archive metadata must be bounded regular files")
            raw = archive.extractfile(member).read()
            return raw, json.loads(raw)

        _, manifests = metadata("manifest.json")
        if len(manifests) != 1 or manifests[0].get("RepoTags") != ["target-runtime:build"]:
            raise ValueError("Exactly the tested runtime image must be saved")
        config_raw, config = metadata(manifests[0]["Config"])
        config_id = "sha256:" + hashlib.sha256(config_raw).hexdigest()
        if config.get("architecture") != "amd64" or config.get("os") != "linux":
            raise ValueError("Only the tested Linux amd64 runtime is admitted")
        if build_image_id != config_id:
            _, index = metadata("index.json")
            if not any(item.get("digest") == build_image_id for item in index.get("manifests", [])):
                raise ValueError("Archive does not contain the exact tested OCI image")
            build_raw, build = metadata("blobs/sha256/" + build_image_id[7:])
            if "sha256:" + hashlib.sha256(build_raw).hexdigest() != build_image_id:
                raise ValueError("Tested OCI image metadata digest mismatch")
            if "manifests" in build:
                platforms = [item for item in build["manifests"]
                             if item.get("platform") == {"architecture": "amd64", "os": "linux"}]
                if len(platforms) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", platforms[0].get("digest", "")):
                    raise ValueError("Exactly one tested Linux amd64 platform required")
                platform_raw, build = metadata("blobs/sha256/" + platforms[0]["digest"][7:])
                if "sha256:" + hashlib.sha256(platform_raw).hexdigest() != platforms[0]["digest"]:
                    raise ValueError("Tested platform metadata digest mismatch")
            if build.get("config", {}).get("digest") != config_id:
                raise ValueError("Saved platform configuration differs from the tested image")
        return config_id


CHECK = r'''
from html.parser import HTMLParser
import http.client
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

class Elements(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.nodes = {}
        self.feed(content)

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if attrs.get("id"):
            self.nodes[attrs["id"]] = (tag, attrs)

test_files = [str(path) for path in Path("/app").rglob("*.py")
              if path.match("test_*.py") or path.match("*_test.py")
              or path.name == "conftest.py" or "tests" in path.parts]
if test_files:
    raise RuntimeError("Application test files must not ship in the runtime image: " + ", ".join(test_files))

from target.evidence_api import from_environment
configured = from_environment()
assert "/api/utilities/<utility>/iq/read" in {rule.rule for rule in configured.url_map.iter_rules()}
assert configured.config["IQ_READ_PROVIDER"] is not None
assert configured.config["IQ_READ_PROVIDER"].native is not None
assert not configured.config["MONITORING_RUNTIME"].enabled
assert configured.config["MONITORING_RUNTIME"].assessor.iq_reader is configured.config["IQ_READ_PROVIDER"]
del configured

host = os.environ["EVIDENCE_PORTAL_ORIGIN"].removeprefix("https://")
started = time.monotonic()
with tempfile.TemporaryFile(mode="w+") as logs:
    process = subprocess.Popen([sys.executable, "-m", "target.evidence_server"], stdout=logs, stderr=logs)
    try:
        while True:
            if process.poll() is not None:
                raise RuntimeError("Cloud listener exited before readiness")
            try:
                connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
                connection.request("GET", "/", headers={"Host": host, "X-Forwarded-Proto": "https"})
                reply = connection.getresponse()
                body = reply.read()
                connection.close()
                if reply.status == 200:
                    break
                raise RuntimeError("Cloud listener did not serve the expected origin")
            except (ConnectionRefusedError, TimeoutError):
                if time.monotonic() - started >= 60:
                    raise RuntimeError("Cloud listener startup exceeded 60 seconds")
                time.sleep(.25)
        assert b"process" in body.lower()
        for path, expected in [
            ("/administration/", b'href="/administration/simulation"'),
            ("/administration/simulation", b"DEMO ANIMATION + SEPARATE REAL UTILITY TEST"),
            ("/administration/static/simulation_data.js", b"WaterGuardSession"),
            ("/administration/static/synthetic_data.js", b"const SyntheticData"),
            ("/administration/static/workspace_session.js", b"const WaterGuardSession"),
        ]:
            connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
            connection.request("GET", path, headers={"Host": host, "X-Forwarded-Proto": "https"})
            reply = connection.getresponse()
            content = reply.read()
            assert reply.status == 200 and expected in content, (path, reply.status)
            if path.endswith("/simulation"):
                policy = reply.getheader("Content-Security-Policy")
                assert "connect-src 'self'" in policy and "'unsafe-inline'" not in policy
                assert b"Play, Next and Reset are browser-only." in content
                nodes = Elements(content.decode()).nodes
                tag, generate = nodes["utility-generate"]
                assert tag == "button" and "disabled" in generate
                assert generate["aria-describedby"] == "utility-generate-reason"
                assert nodes["utility-generate-reason"][1]["aria-live"] == "polite"
                assert b'<button id="utility-read" disabled>' in content
            connection.close()
        for path, headers, expected in [
            ("/", {"Host": host}, 403),
            ("/", {"Host": host, "X-Forwarded-Proto": "https,http"}, 403),
            ("/", {"Host": "untrusted.invalid", "X-Forwarded-Host": host, "X-Forwarded-Proto": "https"}, 403),
            ("/api/utilities/utility-demo-001/evidence", {"Host": host, "X-Forwarded-Proto": "https"}, 401),
            ("/api/utilities/utility-demo-001/signals?windowMinutes=15", {"Host": host, "X-Forwarded-Proto": "https"}, 401),
            ("/api/utilities/utility-demo-001/iq/read", {"Host": host, "X-Forwarded-Proto": "https"}, 401),
            ("/administration/api/configuration/utilities/utility-demo-001/synthetic-data",
             {"Host": host, "X-Forwarded-Proto": "https"}, 401),
        ]:
            connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
            connection.request("GET", path, headers=headers)
            reply = connection.getresponse()
            reply.read()
            connection.close()
            assert reply.status == expected, (path, reply.status, expected)
        print("Disconnected 0.25-vCPU/512-MiB cloud listener: test separation, origin and missing-reader denials passed")
    except BaseException:
        logs.seek(0)
        print(logs.read(), file=sys.stderr)
        raise
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--archive-sha256")
    parser.add_argument("--build-image-id")
    parser.add_argument("--decision", action="store_true",
                        help="Verify paused Decision startup with the exact source policy hash; no model call")
    args = parser.parse_args()
    if any((args.archive, args.archive_sha256, args.build_image_id)):
        if not all((args.archive, args.archive_sha256, args.build_image_id)):
            parser.error("Archive verification requires archive, trusted SHA-256 and tested build image ID")
        config_id = archive_config_id(args.archive, args.archive_sha256, args.build_image_id)
        loaded_id = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", args.image], text=True).strip()
        if loaded_id not in (config_id, args.build_image_id):
            raise ValueError("Loaded runtime is not the exact tested archive image")
    environment = {
        "EVIDENCE_NATIVE_SECURITY": json.dumps({"workspaceName": "law-target-imagecheck",
                                               "analyticRuleIds": ["11111111-1111-4111-8111-111111111111"]}),
        "EVIDENCE_HOSTING_MODE": "container-apps",
        "EVIDENCE_PORTAL_ORIGIN": "https://ca-swutgt-evidence.image-check.westus3.azurecontainerapps.io",
        "EVIDENCE_API_AUDIENCE": "33333333-3333-4333-8333-333333333333",
        "EVIDENCE_SPA_CLIENT_ID": "44444444-4444-4444-8444-444444444444",
        "EVIDENCE_WORKSPACE_ID": "11111111-1111-4111-8111-111111111111",
        "EVIDENCE_READERS": '{"22222222-2222-4222-8222-222222222222":["utility-demo-001"]}',
        "EVIDENCE_IQ_COSMOS_ENDPOINT": "https://cosmos-target-imagecheck.documents.azure.com",
        "EVIDENCE_IQ_CONTEXT_VERSION": "1.0.0",
        "EVIDENCE_CONFIGURATION_EDITORS": '{"22222222-2222-4222-8222-222222222222":{"utility-demo-001":["view","edit"]}}',
        "EVIDENCE_CONFIGURATION_PUBLISHING": "true",
        "EVIDENCE_MONITORING_CONTEXT_ENABLED": "true",
        "EVIDENCE_MONITORING_RUNTIME": json.dumps({
            "enabled": False, "configurationVersion": 0, "agentVersion": "1",
            "agentEndpoint": "https://ai-swutgt-imagecheck.services.ai.azure.com/api/projects/target-monitoring",
            "emailEndpoint": "https://acs-swutgt-imagecheck.unitedstates.communication.azure.com",
            "senderAddress": "DoNotReply@imagecheck.azurecomm.net",
            "recipient": "srvenkat@microsoft.com",
        }),
    }
    if args.decision:
        manifest = json.loads((Path(__file__).resolve().parents[1]
                               / "config" / "monitoring-agent.json").read_text(encoding="utf-8"))
        digest = hashlib.sha256(json.dumps(
            manifest, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        monitoring = json.loads(environment["EVIDENCE_MONITORING_RUNTIME"])
        monitoring.update(agentVersion="", assessmentInterface="microsoft-decision-v1",
                          decisionPolicySha256=digest)
        environment["EVIDENCE_MONITORING_RUNTIME"] = json.dumps(monitoring)
    command = ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "512m",
               "--memory-swap", "512m", "--cpus", "0.25", "--entrypoint", "python"]
    for key, value in environment.items():
        command.extend(["--env", f"{key}={value}"])
    command.extend([args.image, "-"])
    subprocess.run(command, input=CHECK, text=True, check=True, timeout=90)


if __name__ == "__main__":
    main()
