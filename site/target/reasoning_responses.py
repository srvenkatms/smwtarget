"""Bounded Responses protocol; opaque reasoning is never user-visible text."""
from copy import deepcopy
import json
import re

PROTOCOL_DIAGNOSTIC_BYTES = 2048
CALL_ID = re.compile(r"[a-zA-Z0-9_-]{1,128}")
RESPONSE_ID = re.compile(r"[a-zA-Z0-9_-]{1,256}")
REFERENCE_VALUE = re.compile(r"[a-zA-Z0-9_.-]{1,128}")
OUTPUT_PROVENANCE = {"agent_reference", "response_id"}
DIAGNOSTIC_FIELDS = ("arguments", "call_id", "content", "encrypted_content", "id",
                     "name", "role", "status", "summary", "type",
                     "agent_reference", "response_id", "namespace", "caller", "async")


class ResponseProtocolError(ValueError):
    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def _json_type(value):
    return {dict: "object", list: "array", str: "string", bool: "boolean",
            int: "number", float: "number", type(None): "null"}.get(type(value), "other")


def protocol_shape(response, *, expected_function=None, expected_agent=None):
    """Keep only fixed field names, types and counts, never model-provided text."""
    output = response.get("output") if isinstance(response, dict) else None
    items = output if isinstance(output, list) else []
    shape = {"schemaVersion": "1", "responseType": _json_type(response),
             "outputType": _json_type(output), "outputCount": len(items), "items": [],
             "itemsOmitted": max(0, len(items) - 2)}
    for item in items[:2]:
        detail = {"valueType": _json_type(item)}
        if isinstance(item, dict):
            kind, status = item.get("type"), item.get("status")
            detail.update(
                itemType=kind if kind in ("reasoning", "function_call", "message") else "other",
                status=status if status in ("completed", "in_progress", "incomplete", None) else "other",
                fieldTypes={key: _json_type(item[key]) for key in DIAGNOSTIC_FIELDS if key in item},
                unrecognizedFieldCount=len(set(item) - set(DIAGNOSTIC_FIELDS)))
            if kind == "function_call":
                arguments, call_id = item.get("arguments"), item.get("call_id")
                detail.update(
                    functionNameMatchesExpected=expected_function is not None and item.get("name") == expected_function,
                    argumentsCharacters=len(arguments) if isinstance(arguments, str) else None,
                    callIdFormatValid=isinstance(call_id, str) and CALL_ID.fullmatch(call_id) is not None)
            if kind == "reasoning":
                detail.update(summaryEmpty=item.get("summary") == [],
                              contentEmpty=item.get("content") in (None, []),
                              encryptedContentNonempty=isinstance(item.get("encrypted_content"), str)
                              and bool(item["encrypted_content"]))
            if kind in ("reasoning", "function_call", "message"):
                reference = item.get("agent_reference")
                if isinstance(reference, dict):
                    detail["agentReference"] = {
                        "fieldTypes": {key: _json_type(reference[key]) for key in ("type", "name", "version")
                                       if key in reference},
                        "unrecognizedFieldCount": len(set(reference) - {"type", "name", "version"}),
                        "typeMatchesExpected": reference.get("type") == "agent_reference",
                        "nameMatchesExpected": isinstance(expected_agent, dict)
                        and reference.get("name") == expected_agent.get("name"),
                        "versionMatchesExpected": isinstance(expected_agent, dict) and "version" in reference
                        and reference["version"] == expected_agent.get("version"),
                    }
                if "response_id" in item:
                    detail["responseIdMatchesOuter"] = isinstance(item["response_id"], str) and (
                        item["response_id"] == response.get("id"))
                if "namespace" in item:
                    detail["namespaceEmpty"] = item["namespace"] == ""
                if "caller" in item:
                    caller = item["caller"]
                    kind = caller.get("type") if isinstance(caller, dict) else None
                    detail["callerKind"] = (kind if kind in ("direct", "program")
                                            else "null" if caller is None else "other")
                if type(item.get("async")) is bool:
                    detail["async"] = item["async"]
        shape["items"].append(detail)
    while shape["items"] and len(json.dumps(shape, sort_keys=True).encode()) > PROTOCOL_DIAGNOSTIC_BYTES - 128:
        shape["items"].pop()
        shape["itemsOmitted"] += 1
    return shape


def _validate_provenance(item, response, expected_agent):
    kind = item["type"].replace("_", "-")
    if "agent_reference" in item:
        reference = item["agent_reference"]
        if (not isinstance(reference, dict) or set(reference) - {"type", "name", "version"}
                or reference.get("type") != "agent_reference"
                or not isinstance(reference.get("name"), str)
                or REFERENCE_VALUE.fullmatch(reference["name"]) is None
                or "version" in reference and (not isinstance(reference["version"], str)
                    or REFERENCE_VALUE.fullmatch(reference["version"]) is None)):
            raise ResponseProtocolError(kind + "-agent-reference-type", "Malformed output provenance")
        if (not isinstance(expected_agent, dict) or expected_agent.get("type") != "agent_reference"
                or not isinstance(expected_agent.get("version"), str)
                or REFERENCE_VALUE.fullmatch(expected_agent["version"]) is None
                or reference["name"] != expected_agent.get("name")):
            raise ResponseProtocolError(kind + "-agent-mismatch", "Unmatched output provenance")
        if "version" in reference and reference["version"] != expected_agent["version"]:
            raise ResponseProtocolError(kind + "-agent-version-mismatch", "Unmatched output provenance")
    if "response_id" in item:
        response_id = item["response_id"]
        if (not isinstance(response_id, str) or RESPONSE_ID.fullmatch(response_id) is None
                or response_id != response.get("id")):
            raise ResponseProtocolError(kind + "-response-id-mismatch", "Unmatched output response identity")


def request_options(*, agent_reference=False):
    # Persisted agents own reasoning settings; Responses rejects this override.
    return {"max_output_tokens": 8192, **(
        {} if agent_reference else {"reasoning": {"effort": "medium"}})}


def response_item(response, *, allow_call=False, expected_agent=None):
    if (not isinstance(response, dict) or response.get("status") != "completed"
            or response.get("incomplete_details") is not None
            or response.get("error") is not None
            or not isinstance(response.get("output"), list) or not response["output"]):
        raise ResponseProtocolError("response-incomplete-or-malformed", "A completed Responses output is required")
    reasoning, visible, ids = [], None, set()
    for item in response["output"]:
        if not isinstance(item, dict):
            raise ResponseProtocolError("output-item-not-object", "Malformed Responses item")
        if item.get("type") == "reasoning":
            if (visible is not None or not {"id", "type", "summary"} <= set(item)
                    or set(item) - {"id", "type", "summary", "status", "encrypted_content", "content"} - OUTPUT_PROVENANCE
                    or not isinstance(item["id"], str)
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", item["id"])
                    or item["id"] in ids or item["summary"] != []
                    or item.get("content", []) not in (None, [])
                    or item.get("status") not in (None, "completed")
                    or item.get("encrypted_content") is not None and (
                        not isinstance(item["encrypted_content"], str)
                        or not 0 < len(item["encrypted_content"].encode()) <= 64000)):
                raise ResponseProtocolError("unsupported-reasoning-item",
                                            "Unsupported reasoning item; plaintext reasoning is not accepted")
            _validate_provenance(item, response, expected_agent)
            ids.add(item["id"])
            reasoning.append(deepcopy(item))
            continue
        if visible is not None:
            raise ResponseProtocolError("multiple-visible-items", "Exactly one message or allowed function call is required")
        visible = item
        if item.get("type") == "function_call" and allow_call:
            reason = None
            if set(item) - {"type", "id", "name", "call_id", "arguments", "status"} - OUTPUT_PROVENANCE:
                reason = "function-call-extra-fields"
            elif item.get("status", "completed") != "completed":
                reason = "function-call-not-completed"
            elif not isinstance(item.get("name"), str):
                reason = "function-call-name-not-string"
            elif not isinstance(item.get("arguments"), str):
                reason = "function-call-arguments-not-string"
            elif not isinstance(item.get("call_id"), str):
                reason = "function-call-id-not-string"
            elif CALL_ID.fullmatch(item["call_id"]) is None:
                reason = "function-call-id-format"
            if reason:
                raise ResponseProtocolError(reason, "Malformed function call")
            _validate_provenance(item, response, expected_agent)
        elif (item.get("type") != "message" or item.get("role") != "assistant"
                or item.get("status", "completed") != "completed"
                or not isinstance(item.get("content"), list) or len(item["content"]) != 1
                or not isinstance(item["content"][0], dict)
                or item["content"][0].get("type") != "output_text"
                or not isinstance(item["content"][0].get("text"), str)):
            raise ResponseProtocolError("unsupported-assistant-output", "Exactly one literal assistant result is required")
        else:
            _validate_provenance(item, response, expected_agent)
    if visible is None:
        raise ResponseProtocolError("missing-visible-item", "Reasoning without a final message or function call is incomplete")
    return reasoning, visible


def continuation_items(response, *, expected_agent=None):
    reasoning, item = response_item(response, allow_call=True, expected_agent=expected_agent)
    if any(not entry.get("encrypted_content") for entry in reasoning):
        raise ResponseProtocolError("missing-opaque-continuation",
                                    "Stateless continuation requires opaque encrypted reasoning state")
    projected = [*reasoning, deepcopy(item)]
    for entry in projected:
        for key in OUTPUT_PROVENANCE:
            entry.pop(key, None)
    return projected


def response_text(response, *, expected_agent=None):
    return response_item(response, expected_agent=expected_agent)[1]["content"][0]["text"]
