"""Validate reviewed context and publish immutable versions; no IQ query/advisory layer."""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from lifecycle import context, gates, load_manifest, outputs


def validate(document, approved=False):
    expected = {"utilityId", "version", "status", "approvedBy", "approvalReference", "validFrom",
                "provenance", "simulation", "entities", "relationships", "tags"}
    if set(document) != expected or document["utilityId"] != "utility-demo-001" or document["simulation"] is not True:
        raise ValueError("Unexpected context schema, utility or simulation label")
    if not re.fullmatch(r"\d+\.\d+\.\d+", document["version"]):
        raise ValueError("Semantic context version required")
    if not document["provenance"] or not datetime.fromisoformat(document["validFrom"].replace("Z", "+00:00")).tzinfo:
        raise ValueError("Provenance and timezone-qualified validity required")
    entities = document["entities"]
    ids = {entity["id"] for entity in entities}
    if not ids or len(ids) != len(entities):
        raise ValueError("Unique entity identifiers required")
    kinds = {"Tank", "Pump", "Controller", "HMI", "Gateway"}
    for entity in entities:
        if set(entity) != {"id", "type", "label"} or entity["type"] not in kinds or not entity["label"]:
            raise ValueError("Invalid typed entity")
    for relation in document["relationships"]:
        if set(relation) != {"source", "type", "target"} or relation["source"] not in ids or relation["target"] not in ids:
            raise ValueError("Dangling or malformed relationship")
        if relation["type"] not in {"controls", "fills", "operates", "observes"}:
            raise ValueError("Unsupported relationship type")
    names = set()
    for tag in document["tags"]:
        if set(tag) != {"name", "entity", "register", "scale", "unit"} or tag["entity"] not in ids:
            raise ValueError("Invalid tag mapping")
        if tag["name"] in names or type(tag["register"]) is not int or not 0 <= tag["register"] <= 21 or tag["scale"] != 100:
            raise ValueError("Duplicate or invalid register mapping")
        names.add(tag["name"])
    if approved and (document["status"] != "approved" or not document["approvedBy"] or not document["approvalReference"]):
        raise ValueError("Reviewed approval identity and reference required before publishing")
    return document


def publish(document, foundation):
    from azure.identity import AzureCliCredential
    from azure.storage.blob import BlobServiceClient
    from azure.cosmos import CosmosClient
    from azure.core.exceptions import ResourceExistsError
    from azure.cosmos.exceptions import CosmosResourceExistsError
    from lifecycle import TENANT, SUBSCRIPTION

    validate(document, approved=True)
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    digest = hashlib.sha256(body).hexdigest()
    credential = AzureCliCredential(tenant_id=TENANT, subscription=SUBSCRIPTION)
    blob = BlobServiceClient(foundation["storageUrl"], credential).get_blob_client(
        "context-versions", f"{document['utilityId']}/{document['version']}.json")
    try:
        blob.upload_blob(body, overwrite=False, metadata={"sha256": digest})
    except ResourceExistsError:
        if blob.download_blob().readall() != body:
            raise ValueError("Version already exists with different content; create a new reviewed version")
    container = CosmosClient(foundation["cosmosUrl"], credential).get_database_client("target").get_container_client("context")
    item = {"id": f"context-{document['version']}", **document, "sha256": digest}
    try:
        container.create_item(item)
    except CosmosResourceExistsError:
        existing = container.read_item(item["id"], partition_key=document["utilityId"])
        if existing["sha256"] != digest:
            raise ValueError("Cosmos context version conflict; publishing never overwrites an approved version")
    print("Approved immutable context version published. No active pointer or advisory platform created.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--manifest")
    args = parser.parse_args()
    document = validate(json.loads(Path(args.file).read_text()), approved=args.publish)
    if args.publish:
        if not args.manifest:
            parser.error("--publish requires --manifest")
        gates(load_manifest(args.manifest))
        context()
        publish(document, outputs()["foundation"])
    else:
        print("Context schema validated offline; review-required data was not published.")


if __name__ == "__main__":
    main()
