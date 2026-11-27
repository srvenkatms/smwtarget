"""Render a disconnected dashboard fixture, never query Azure or sign in."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "site"))
from target.evidence import METRICS, normalize, response


def render(output):
    now = datetime.now(timezone.utc)
    payload = dict.fromkeys(METRICS, 0.0)
    payload.update(TankLevelPct=62.4, ClResidual=1.22, ClDoseSetpoint=1.2,
                   DoseRate=1.2, PumpState=1, PumpLowSetpoint=40, PumpHighSetpoint=90)
    workspace = "11111111-1111-4111-8111-111111111111"
    record = normalize([str(uuid.uuid4()), now.isoformat(), now.isoformat(), "plant", "process",
                        json.dumps(payload), ""], workspace, now)
    record["sourceKind"] = "OfflineFixture"
    audit = normalize([str(uuid.uuid4()), now.isoformat(), now.isoformat(), "hmi", "hmi-audit", json.dumps({
        "actor": "offline-fixture-not-a-real-operator", "session": "fixture-session", "path": "/login",
        "method": "POST", "result": 200, "source": "fixture-no-network",
        "requestId": str(uuid.uuid4()), "action": {"operation": "sign-in", "attemptedUser": "offline-fixture"},
    }), ""], workspace, now)
    audit["sourceKind"] = "OfflineFixture"
    fixture = response([record, audit], workspace, 15, now, set())
    fixture["status"] = "offline-fixture"
    for coverage in fixture["coverage"]:
        if coverage["status"] == "queried":
            coverage["status"] = "offline-fixture"
            coverage["note"] = "Generated local fixture. No Azure records queried."
    folder = ROOT / "site" / "target"
    template = (folder / "templates" / "evidence.html").read_text(encoding="utf-8")
    css = (folder / "static" / "evidence.css").read_text(encoding="utf-8")
    script = (folder / "static" / "evidence.js").read_text(encoding="utf-8")
    marker = "  initialize();"
    if script.count(marker) != 1:
        raise ValueError("Preview initialization boundary changed; no speculative rendering")
    script = script.replace(marker,
        "  render(" + json.dumps(fixture, allow_nan=False) + ");\n"
        '  el("sign-in").disabled = true;\n'
        '  note("OFFLINE FIXTURE PREVIEW / NOT DEPLOYED / NO AZURE QUERIES / SIGN-IN DISABLED");')
    template = template.replace('<link rel="stylesheet" href="/static/evidence.css">', f"<style>{css}</style>")
    template = template.replace('<script src="/static/evidence.js" defer></script>', "")
    template = template.replace("</body>", f"<script>{script}</script></body>")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template, encoding="utf-8")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / ".local" / "evidence-preview.html")
    print(render(parser.parse_args().output))
