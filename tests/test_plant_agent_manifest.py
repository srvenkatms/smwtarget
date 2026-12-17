from copy import deepcopy
import json
from pathlib import Path

import pytest

from foundry_reconcile import reconcile

ROOT = Path(__file__).resolve().parents[1]


def manifest():
    return json.loads((ROOT / "config" / "plant-assessment-agent.json").read_text())


def test_reconcile_process_assessor_preserves_immutable_definition_and_reuses_exact_version():
    value = manifest()
    versions, calls = [], []

    def request(method, path, body=None):
        calls.append((method, path))
        if method == "GET":
            return {"data": deepcopy(versions), "has_more": False}
        assert path == "/agents/target-plant-assessment/versions?api-version=v1"
        result = {**deepcopy(body), "version": "1"}
        versions.append(result)
        return result

    first = reconcile("https://unused.invalid", value, "unused", request=request)
    assert first["changed"] is True
    assert first["version"] == "1"
    again = reconcile("https://unused.invalid", value, "unused", request=request)
    assert again["changed"] is False
    assert again["definitionSha256"] == first["definitionSha256"]
    assert [method for method, _ in calls] == ["GET", "POST", "GET"]


@pytest.mark.parametrize("damage", ["write-function", "arbitrary-query", "external-tool"])
def test_new_process_role_cannot_reconcile_arbitrary_or_write_capable_tools(damage):
    value = manifest()
    tool = value["definition"]["tools"][0]
    if damage == "write-function":
        tool["name"] = "operate_equipment"
    elif damage == "arbitrary-query":
        tool["parameters"]["properties"]["query"] = {"type": "string"}
        tool["parameters"]["required"].append("query")
    else:
        tool["type"] = "web_search"

    def forbidden(*args):
        pytest.fail("Invalid tool definition must be rejected before remote access")

    with pytest.raises(ValueError):
        reconcile("https://unused.invalid", value, "unused", request=forbidden)
