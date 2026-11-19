"""Create only the approved-knowledge index schema; no retrieval/advisory runtime."""
import argparse

from azure.identity import AzureCliCredential
from azure.search.documents.indexes import SearchIndexClient
from azure.search.documents.indexes.models import SearchIndex, SimpleField, SearchableField, SearchFieldDataType
from azure.core.exceptions import ResourceNotFoundError

from lifecycle import TENANT, SUBSCRIPTION, context, gates, load_manifest, outputs

FIELDS = [
    SimpleField(name="id", type=SearchFieldDataType.String, key=True),
    SimpleField(name="utilityId", type=SearchFieldDataType.String, filterable=True),
    SimpleField(name="version", type=SearchFieldDataType.String, filterable=True),
    SimpleField(name="sourceUri", type=SearchFieldDataType.String),
    SearchableField(name="content", type=SearchFieldDataType.String),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()
    gates(load_manifest(args.manifest))
    context()
    credential = AzureCliCredential(tenant_id=TENANT, subscription=SUBSCRIPTION)
    client = SearchIndexClient(outputs()["foundation"]["searchUrl"], credential)
    try:
        existing = client.get_index("approved-knowledge-v1")
    except ResourceNotFoundError:
        client.create_index(SearchIndex(name="approved-knowledge-v1", fields=FIELDS))
    else:
        if [(f.name, f.type) for f in existing.fields] != [(f.name, f.type) for f in FIELDS]:
            raise ValueError("Existing index schema differs; review/version explicitly rather than mutate")
    print("Approved knowledge v1 index schema present; documents and advisory workflows are not enabled.")


if __name__ == "__main__":
    main()
