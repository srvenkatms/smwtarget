"""Check the real cloud listener in a resource-limited, disconnected container."""
import argparse
import subprocess


CHECK = r'''
import http.client
import os
import subprocess
import sys
import tempfile
import time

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
        for path, headers, expected in [
            ("/", {"Host": host}, 403),
            ("/", {"Host": host, "X-Forwarded-Proto": "https,http"}, 403),
            ("/", {"Host": "untrusted.invalid", "X-Forwarded-Host": host, "X-Forwarded-Proto": "https"}, 403),
            ("/api/utilities/utility-demo-001/evidence", {"Host": host, "X-Forwarded-Proto": "https"}, 401),
        ]:
            connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=5)
            connection.request("GET", path, headers=headers)
            reply = connection.getresponse()
            reply.read()
            connection.close()
            assert reply.status == expected, (path, reply.status, expected)
        print("Disconnected 0.25-vCPU/512-MiB cloud listener: origin and missing-reader denials passed")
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
    args = parser.parse_args()
    environment = {
        "EVIDENCE_HOSTING_MODE": "container-apps",
        "EVIDENCE_PORTAL_ORIGIN": "https://ca-swutgt-evidence.image-check.westus3.azurecontainerapps.io",
        "EVIDENCE_API_AUDIENCE": "33333333-3333-4333-8333-333333333333",
        "EVIDENCE_SPA_CLIENT_ID": "44444444-4444-4444-8444-444444444444",
        "EVIDENCE_WORKSPACE_ID": "11111111-1111-4111-8111-111111111111",
        "EVIDENCE_READERS": '{"22222222-2222-4222-8222-222222222222":["utility-demo-001"]}',
    }
    command = ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "512m",
               "--memory-swap", "512m", "--cpus", "0.25", "--entrypoint", "python"]
    for key, value in environment.items():
        command.extend(["--env", f"{key}={value}"])
    command.extend([args.image, "-"])
    subprocess.run(command, input=CHECK, text=True, check=True, timeout=90)


if __name__ == "__main__":
    main()
