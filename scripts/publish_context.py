"""Validate reviewed context and publish immutable versions; no IQ query/advisory layer."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from lifecycle import gates, load_manifest, outputs
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "site"))
from target.context import validate


def publish(document, foundation):
    from azure_credentials import credential
    from azure.storage.blob import BlobServiceClient
    from azure.cosmos import CosmosClient
    from azure.core.exceptions import ResourceExistsError
    from azure.cosmos.exceptions import CosmosResourceExistsError

    validate(document, approved=True)
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    digest = hashlib.sha256(body).hexdigest()
    scoped_credential = credential()
    blob = BlobServiceClient(foundation["storageUrl"], scoped_credential).get_blob_client(
        "context-versions", f"{document['utilityId']}/{document['version']}.json")
    try:
        blob.upload_blob(body, overwrite=False, metadata={"sha256": digest})
    except ResourceExistsError:
        if blob.download_blob().readall() != body:
            raise ValueError("Version already exists with different content; create a new reviewed version")
    container = CosmosClient(foundation["cosmosUrl"], scoped_credential).get_database_client("target").get_container_client("context")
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
        publish(document, outputs()["foundation"])
    else:
        print("Context schema validated offline; review-required data was not published.")


if __name__ == "__main__":
    main()
