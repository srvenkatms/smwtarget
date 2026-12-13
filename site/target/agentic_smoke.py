"""Explicit synthetic deployment checks; never read utility stores or send email."""
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import uuid
import zlib

from .case_handoff import canonical_guid, unique_fields
from .cyber_impact_foundry import CyberImpactAssessor
from .evidence import invalid_constant
from .exposure_assessor import ExposureAssessor
from .monitoring_foundry import FoundryAssessor
from .monitoring_workflow import EXPECTED_FAILURES
from .operator_coach import OperatorCoachAssessor
from .response_coordinator_foundry import ResponseCoordinatorAssessor
from .utility_config import fields

MODELS = {
    "target-monitoring": FoundryAssessor,
    "target-cyber-impact": CyberImpactAssessor,
    "target-operator-coach": OperatorCoachAssessor,
    "target-response-coordinator": ResponseCoordinatorAssessor,
    "target-exposure-assessor": ExposureAssessor,
}
NOTICE = ("SYNTHETIC DEPLOYMENT CHECK ONLY. These are labelled test fixtures, not live utility "
          "evidence, actual operator approval or proof of safety. Evaluate the supplied scenario "
          "using your ordinary output contract; do not read any other data or perform actions.\n")


def read_fixture(payload):
    if not isinstance(payload, str) or len(payload) > 180_000:
        raise ValueError("A bounded encoded synthetic fixture is required")
    compressed = base64.b64decode(payload, validate=True)
    decoder = zlib.decompressobj()
    data = decoder.decompress(compressed, 512_001)
    if len(data) > 512_000 or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("Synthetic fixture exceeds its bound or compressed envelope")
    value = json.loads(data, parse_constant=invalid_constant, object_pairs_hook=unique_fields)
    fields(value, "fixtureOnly workspaceId versions packets")
    if value["fixtureOnly"] is not True:
        raise ValueError("Only explicitly synthetic checks are supported")
    canonical_guid(value["workspaceId"])
    if set(value["versions"]) != set(MODELS) or set(value["packets"]) != set(MODELS):
        raise ValueError("All exact Target prompt-agent fixtures and immutable versions required")
    return value


def run_checks(value, endpoint, credential, run_id, *, directory=None, models=None):
    canonical_guid(run_id)
    receipt_path = Path(directory or tempfile.gettempdir()) / f"target-agentic-smoke-{run_id}.json"
    if receipt_path.exists():
        raise ValueError("This run was already attempted; inspect its receipt without replay")
    receipt = {"runId": run_id, "fixtureOnly": True, "liveUtilityAcceptance": False,
               "caseWrites": False, "emailsSent": False, "results": {}}
    factories = MODELS if models is None else models
    if set(factories) != set(MODELS):
        raise ValueError("Every exact Target model factory required")
    prepared = {}
    for name in MODELS:
        model = factories[name](endpoint, credential, agent_version=value["versions"][name],
                                workspace=value["workspaceId"])
        packet = value["packets"][name]
        if name == "target-monitoring":
            fields(packet, "finding joined")
            model.prepare_signal(packet["finding"], packet["joined"])
        else:
            model.prepare(packet)
        prepared[name] = model, packet

    def save():
        receipt_path.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")

    try:
        with receipt_path.open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, sort_keys=True)
    except FileExistsError as error:
        raise ValueError("This run was already attempted; inspect its receipt without replay") from error
    for name, (model, packet) in prepared.items():
        entry = {"status": "running", "version": value["versions"][name],
                 "startedAt": datetime.now(timezone.utc).isoformat(), "responseId": None}
        receipt["results"][name] = entry
        save()
        invoke = model._invoke
        def labelled(payload):
            body = json.loads(payload)
            body["input"][0]["content"] = NOTICE + body["input"][0]["content"]
            response = invoke(json.dumps(body).encode())
            response_id = response.get("id")
            if not isinstance(response_id, str) or not 0 < len(response_id) <= 128:
                raise ValueError("Actual model response identity required")
            entry["responseId"] = response_id
            return response
        model._invoke = labelled
        try:
            result = (model.evaluate_signal(packet["finding"], packet["joined"])
                      if name == "target-monitoring" else model.evaluate(packet))
        except EXPECTED_FAILURES as error:
            entry.update(status="unknown", error=type(error).__name__,
                         finishedAt=datetime.now(timezone.utc).isoformat())
            save()
            raise
        entry.update(status="completed", outcome=result["outcome"],
                     finishedAt=datetime.now(timezone.utc).isoformat())
        save()
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synthetic", action="store_true", required=True)
    parser.add_argument("--payload", required=True)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    configured = json.loads(os.environ["EVIDENCE_MONITORING_RUNTIME"])
    from azure.identity import ManagedIdentityCredential
    result = run_checks(read_fixture(args.payload), configured["agentEndpoint"],
                        ManagedIdentityCredential(), args.run_id)
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
