"""Pure context schema validation; approval fields are not authority verification."""
from datetime import datetime
import re


def validate(document, approved=False, *, utility="utility-demo-001"):
    expected = {"utilityId", "version", "status", "approvedBy", "approvalReference", "validFrom",
                "provenance", "simulation", "entities", "relationships", "tags"}
    if set(document) != expected or document["utilityId"] != utility or document["simulation"] is not True:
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
