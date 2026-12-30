"""Bounded Responses protocol; opaque reasoning is never user-visible text."""
from copy import deepcopy
import re


def request_options(*, agent_reference=False):
    # Persisted agents own reasoning settings; Responses rejects this override.
    return {"max_output_tokens": 8192, **(
        {} if agent_reference else {"reasoning": {"effort": "medium"}})}


def response_item(response, *, allow_call=False):
    if (not isinstance(response, dict) or response.get("status") != "completed"
            or response.get("incomplete_details") is not None
            or response.get("error") is not None
            or not isinstance(response.get("output"), list) or not response["output"]):
        raise ValueError("A completed Responses output is required")
    reasoning, visible, ids = [], None, set()
    for item in response["output"]:
        if not isinstance(item, dict):
            raise ValueError("Malformed Responses item")
        if item.get("type") == "reasoning":
            if (visible is not None or not {"id", "type", "summary"} <= set(item)
                    or set(item) - {"id", "type", "summary", "status", "encrypted_content", "content"}
                    or not isinstance(item["id"], str)
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", item["id"])
                    or item["id"] in ids or item["summary"] != []
                    or item.get("content", []) not in (None, [])
                    or item.get("status") not in (None, "completed")
                    or item.get("encrypted_content") is not None and (
                        not isinstance(item["encrypted_content"], str)
                        or not 0 < len(item["encrypted_content"].encode()) <= 64000)):
                raise ValueError("Unsupported reasoning item; plaintext reasoning is not accepted")
            ids.add(item["id"])
            reasoning.append(deepcopy(item))
            continue
        if visible is not None:
            raise ValueError("Exactly one message or allowed function call is required")
        visible = item
        if item.get("type") == "function_call" and allow_call:
            if (set(item) - {"type", "id", "name", "call_id", "arguments", "status"}
                    or item.get("status", "completed") != "completed"
                    or not isinstance(item.get("name"), str)
                    or not isinstance(item.get("arguments"), str)
                    or not isinstance(item.get("call_id"), str)
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", item["call_id"])):
                raise ValueError("Malformed function call")
        elif (item.get("type") != "message" or item.get("role") != "assistant"
                or item.get("status", "completed") != "completed"
                or not isinstance(item.get("content"), list) or len(item["content"]) != 1
                or not isinstance(item["content"][0], dict)
                or item["content"][0].get("type") != "output_text"
                or not isinstance(item["content"][0].get("text"), str)):
            raise ValueError("Exactly one literal assistant result is required")
    if visible is None:
        raise ValueError("Reasoning without a final message or function call is incomplete")
    return reasoning, visible


def continuation_items(response):
    reasoning, item = response_item(response, allow_call=True)
    if any(not entry.get("encrypted_content") for entry in reasoning):
        raise ValueError("Stateless continuation requires opaque encrypted reasoning state")
    return [*reasoning, deepcopy(item)]


def response_text(response):
    return response_item(response)[1]["content"][0]["text"]
