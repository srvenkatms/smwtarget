"""Unwired create-only draft storage; runtime write admission remains unavailable."""
from copy import deepcopy
import json

from azure.core.exceptions import AzureError
from azure.cosmos.exceptions import CosmosResourceExistsError

from .case_handoff import build_draft, canonical_guid, seal_draft
from .evidence import UTILITY
from .utility_impact import build_impact_draft

COSMOS_METADATA = {"_rid", "_self", "_etag", "_attachments", "_ts"}


class CaseConflict(RuntimeError):
    pass


class CaseStorageUnavailable(RuntimeError):
    pass


def draft_envelope(request, workspace, now, context=None):
    workspace = canonical_guid(workspace)
    if not isinstance(request, dict) or request.get("workspaceId") != workspace:
        raise ValueError("Case input must match the configured utility workspace")
    packet = (build_draft(request, now) if context is None
              else build_impact_draft(request, context, now))
    case_id = packet["draft"]["caseId"]
    body = {
        "id": f"case-draft-{case_id}", "schemaVersion": "1", "recordType": "case-draft",
        "utilityId": UTILITY, "workspaceId": workspace, "caseId": case_id,
        "packetJson": json.dumps(packet, sort_keys=True, separators=(",", ":"), allow_nan=False),
        "creationAudit": {
            "eventType": "draft-envelope-created", "caseId": case_id, "utilityId": UTILITY,
            "recordedAt": packet["draft"]["createdAt"], "timestampBasis": "application-pre-create",
            "draftContentSha256": packet["contentSha256"], "actorId": None,
            "actorAuthority": "unavailable", "reviewAuthority": "unavailable",
        },
        "admission": {"runtimeWritePolicy": "unavailable", "retentionPolicy": "unresolved"},
    }
    return {**body, "envelopeSha256": seal_draft(body)["contentSha256"]}


class CosmosDraftStore:
    def __init__(self, container, workspace):
        self.container, self.workspace = container, canonical_guid(workspace)

    def create(self, request, now, context=None):
        item = draft_envelope(request, self.workspace, now, context)
        expected = deepcopy(item)
        expected_hash = seal_draft(expected)["contentSha256"]
        try:
            created = self.container.create_item(body=item)
        except CosmosResourceExistsError as error:
            raise CaseConflict(
                "Draft ID already exists; never overwrite or infer an idempotent success") from error
        except AzureError as error:
            raise CaseStorageUnavailable(
                "Create outcome unavailable; verify the exact draft ID independently before retrying") from error
        try:
            confirmed = isinstance(created, dict) and seal_draft({
                key: value for key, value in created.items() if key not in COSMOS_METADATA
            })["contentSha256"] == expected_hash
        except (TypeError, ValueError) as error:
            raise CaseStorageUnavailable("Invalid create response; the draft may exist, no success inferred") from error
        if not confirmed:
            raise CaseStorageUnavailable(
                "Create response differs from the exact envelope; the draft may exist, no success inferred")
        return {
            "id": expected["id"], "utilityId": UTILITY, "caseId": expected["caseId"],
            "draftContentSha256": expected["creationAudit"]["draftContentSha256"],
            "envelopeSha256": expected["envelopeSha256"], "storageOutcome": "created",
            "actorAuthority": "unavailable", "reviewAuthority": "unavailable",
        }
