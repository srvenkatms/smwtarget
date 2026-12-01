from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from target.case_handoff import MAX_INPUT_BYTES
from target.evidence import METRICS, normalize
from utility_impact import build_impact_draft, main

NOW = datetime(2026, 11, 28, 18, tzinfo=timezone.utc)
WORKSPACE = "11111111-1111-4111-8111-111111111111"
EVENT = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def context():
    return json.loads((Path(__file__).resolve().parents[1] / "seed" / "context.json").read_text())


def case(level=9, residual=0.1, observed=NOW, ingested=NOW):
    values = {tag: 0 for tag in METRICS}
    values.update(TankLevelPct=level, ClResidual=residual)
    record = normalize([EVENT, observed.isoformat(), ingested.isoformat(), "plant", "process",
                        json.dumps(values), ""], WORKSPACE, NOW)
    return {"caseId": "22222222-2222-4222-8222-222222222222", "workspaceId": WORKSPACE,
            "title": "Fixture-only impact draft", "summary": "Unit test; not live evidence.",
            "records": [record]}


@pytest.mark.parametrize("level,residual,conditions", [
    (9, 0.1, ["below-demo-bound", "below-demo-bound"]),
    (10, 0.2, ["within-demo-bounds", "within-demo-bounds"]),
    (95, 4, ["within-demo-bounds", "within-demo-bounds"]),
    (96, 4.1, ["above-demo-bound", "above-demo-bound"]),
])
def test_exact_demo_bounds_are_cited_without_impact_or_safety_claims(context, level, residual, conditions):
    packet = build_impact_draft(case(level, residual), context, NOW)
    draft = packet["draft"]
    assessment = draft["utilityImpactAssessment"]
    assert draft["schemaVersion"] == "2" and draft["perceptionFindingVerified"] is False
    assert [item["condition"] for item in assessment["observations"]] == conditions
    assert all(item["provenance"]["recordId"] == EVENT for item in assessment["observations"])
    assert all(item["candidateEntityId"] == "tank-01" and item["mappingStatus"] == "review-required"
               for item in assessment["observations"])
    assert assessment["confirmedUtilityImpact"] is False
    assert assessment["drinkingWaterSafety"] == "not-assessed"
    assert assessment["cyberCausation"] == "not-established"
    assert assessment["context"]["approvalVerified"] is False
    expected = hashlib.sha256(json.dumps(draft, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert packet["contentSha256"] == expected


def test_stale_delayed_and_pre_context_observations_never_become_current(context):
    observed = NOW - timedelta(minutes=7)
    request = case(observed=observed)
    request["records"][0].update(freshness="fresh", delivery="timely")
    context["validFrom"] = (NOW - timedelta(minutes=2)).isoformat()
    assessment = build_impact_draft(request, context, NOW)["draft"]["utilityImpactAssessment"]
    assert assessment["processCoverage"] == "historical-or-delayed-only"
    assert all(item["freshness"] == "stale" and item["delivery"] == "delayed"
               and item["mappingStatus"] == "outside-context-validity"
               and item["candidateEntityId"] is None for item in assessment["observations"])


@pytest.mark.parametrize("mutation", ["foreign", "units", "register", "entity-type", "duplicate",
                                     "future", "timezone", "approval"])
def test_rejects_foreign_inconsistent_or_invalid_context(context, mutation):
    if mutation == "foreign":
        context["utilityId"] = "another-utility"
    elif mutation == "units":
        context["tags"][0]["unit"] = "liters"
    elif mutation == "register":
        context["tags"][0]["register"] = 1
    elif mutation == "entity-type":
        context["tags"][0]["entity"] = "pump-01"
    elif mutation == "duplicate":
        context["tags"].append(deepcopy(context["tags"][0]))
    elif mutation == "future":
        context["validFrom"] = (NOW + timedelta(minutes=1)).isoformat()
    elif mutation == "timezone":
        context["validFrom"] = "2026-11-19T00:00:00+01:00"
    else:
        context["approvedBy"] = "unverified-reviewer"
    with pytest.raises(ValueError):
        build_impact_draft(case(), context, NOW)


def test_missing_mapping_and_claimed_review_stay_unverified_and_change_hash(context):
    first = build_impact_draft(case(), context, NOW)
    context.update(status="approved", approvedBy="fixture-reviewer", approvalReference="fixture-only")
    context["tags"] = [tag for tag in context["tags"] if tag["name"] != "ClResidual"]
    second = build_impact_draft(case(), context, NOW)
    assessment = second["draft"]["utilityImpactAssessment"]
    assert assessment["context"]["submittedReviewState"] == "approved"
    assert assessment["context"]["approvalVerified"] is False
    assert assessment["observations"][1]["mappingStatus"] == "missing-mapping"
    assert assessment["observations"][1]["candidateEntityId"] is None
    assert first["contentSha256"] != second["contentSha256"]


def test_hmi_only_draft_has_no_process_impact_and_minimizes_identity(context):
    request = case()
    request["records"] = [normalize([
        EVENT, NOW.isoformat(), NOW.isoformat(), "hmi", "hmi-audit", json.dumps({
            "actor": "fixture-only-person", "session": "fixture-session", "path": "/setpoint",
            "method": "POST", "result": "intent", "source": "10.250.0.2",
            "requestId": EVENT, "action": {"tag": "ClDoseSetpoint", "value": 1.3},
        }), "",
    ], WORKSPACE, NOW)]
    packet = build_impact_draft(request, context, NOW)
    assessment = packet["draft"]["utilityImpactAssessment"]
    assert assessment["processCoverage"] == "no-process-evidence" and assessment["observations"] == []
    assert "fixture-only-person" not in json.dumps(packet)


def test_cli_writes_case_bound_draft_and_never_overwrites(context, tmp_path):
    source, model, destination = (tmp_path / name for name in ("case.json", "context.json", "impact.json"))
    source.write_text(json.dumps(case()))
    model.write_text(json.dumps(context))
    main(["--input", str(source), "--context", str(model), "--output", str(destination)])
    saved = destination.read_bytes()
    assert json.loads(saved)["draft"]["utilityImpactAssessment"]["humanReview"] == "required"
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--context", str(model), "--output", str(destination)])
    assert destination.read_bytes() == saved


def test_cli_rejects_duplicate_context_fields_before_output(tmp_path):
    source, model, destination = (tmp_path / name for name in ("case.json", "context.json", "impact.json"))
    source.write_text(json.dumps(case()))
    model.write_text('{"utilityId":"utility-demo-001","utilityId":"another-utility"}')
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--context", str(model), "--output", str(destination)])
    assert not destination.exists()


@pytest.mark.parametrize("oversized", ["case", "context"])
def test_cli_bounds_both_actual_input_files(context, tmp_path, oversized):
    source, model, destination = (tmp_path / name for name in ("case.json", "context.json", "impact.json"))
    source.write_text(json.dumps(case()))
    model.write_text(json.dumps(context))
    (source if oversized == "case" else model).write_bytes(b" " * (MAX_INPUT_BYTES + 1))
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--context", str(model), "--output", str(destination)])
    assert not destination.exists()


def test_packaged_impact_route_runs_without_deployment_scripts_or_cloud_credentials(tmp_path):
    root = Path(__file__).resolve().parents[1]
    shutil.copytree(root / "site" / "target", tmp_path / "target", ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "target" / "candidate_context.json").write_bytes((root / "seed" / "context.json").read_bytes())
    source = tmp_path / "case.json"
    source.write_text(json.dumps(case()))
    script = """
import json, sys
from datetime import datetime, timezone
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from target.evidence import PortalSettings, UTILITY, normalize, response
from target.evidence_api import create_app
request = json.loads(open(sys.argv[2]).read())
now = datetime.now(timezone.utc)
record = normalize([request["records"][0]["eventId"], now.isoformat(), now.isoformat(),
                    "plant", "process", json.dumps(request["records"][0]["payload"]), ""],
                   request["workspaceId"], now)
settings = PortalSettings("33333333-3333-4333-8333-333333333333",
                          "44444444-4444-4444-8444-444444444444", request["workspaceId"],
                          "https://portal.platform.swutgt.internal",
                          {"22222222-2222-4222-8222-222222222222": [UTILITY]})
provider = SimpleNamespace(snapshot=lambda minutes: response([record], request["workspaceId"], minutes, now, set()))
reader = SimpleNamespace(authorize=lambda token: (UTILITY,) if token == "fixture" else ())
client = create_app(settings, provider, reader).test_client()
reference = {key: record["provenance"][key] for key in ("workspaceId", "table", "recordId")}
result = client.post("/api/utilities/" + UTILITY + "/case-drafts", base_url=settings.origin,
                     headers={"Authorization":"Bearer fixture"}, json={
                         "windowMinutes":"15", "title":request["title"], "summary":request["summary"],
                         "citations":[reference], "includeImpact":True})
assert result.status_code == 200, result.json
assert not any(module in sys.modules for module in ("lifecycle", "publish_context", "azure_credentials"))
print(json.dumps(result.json))
from pathlib import Path
Path(sys.argv[1], "target", "candidate_context.json").unlink()
result = client.post("/api/utilities/" + UTILITY + "/case-drafts", base_url=settings.origin,
                     headers={"Authorization":"Bearer fixture"}, json={
                         "windowMinutes":"15", "title":request["title"], "summary":request["summary"],
                         "citations":[reference], "includeImpact":True})
assert result.status_code == 503 and "draft" not in result.json
"""
    result = subprocess.run([sys.executable, "-I", "-c", script, str(tmp_path), str(source)],
                            check=True, capture_output=True, text=True)
    assessment = json.loads(result.stdout)["draft"]["utilityImpactAssessment"]
    assert assessment["context"]["approvalVerified"] is False
    assert [item["condition"] for item in assessment["observations"]] == ["below-demo-bound", "below-demo-bound"]
