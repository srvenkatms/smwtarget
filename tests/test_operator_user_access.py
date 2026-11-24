import uuid

import pytest

import operator_user_access as access


@pytest.fixture
def approved_user(monkeypatch):
    monkeypatch.setattr(access.lifecycle, "bicep_template",
                        lambda name: access.lifecycle.ROOT / "infra" / f"{name}.bicep")
    principal = str(uuid.uuid4())
    vm = {"id": f"/subscriptions/{access.lifecycle.SUBSCRIPTION}/resourceGroups/{access.lifecycle.GROUPS[0]}"
          "/providers/Microsoft.Compute/virtualMachines/vm-tgt-operator", "principalId": str(uuid.uuid4())}
    monkeypatch.setattr(access.site_power, "inventory", lambda manifest: [vm])
    user = {"id": principal, "userPrincipalName": "operator@example.test",
            "accountEnabled": True, "userType": "Member"}
    monkeypatch.setattr(access.vpn_access, "get", lambda path: user)
    calls = []
    assignment = {"id": vm["id"] + "/providers/Microsoft.Authorization/roleAssignments/approved",
                  "scope": vm["id"], "principalId": principal, "principalType": "User",
                  "roleDefinitionId": f"/subscriptions/{access.lifecycle.SUBSCRIPTION}"
                  f"/providers/Microsoft.Authorization/roleDefinitions/{access.ROLE}"}
    def azure(*args):
        calls.append(args)
        return [assignment] if args[:3] == ("role", "assignment", "list") else {}
    monkeypatch.setattr(access.lifecycle, "az", azure)
    return user, assignment, calls, vm


def test_login_grant_uses_bicep_and_only_exact_operator_vm_scope(approved_user):
    user, _, calls, vm = approved_user
    report = access.deploy({}, "operator@example.test", "explicit-user-approval")
    deployment = calls[0]
    assert deployment[:3] == ("deployment", "group", "create")
    assert f"principalId={user['id']}" in deployment
    assert deployment[deployment.index("--resource-group") + 1] == access.lifecycle.GROUPS[0]
    assert deployment[deployment.index("--template-file") + 1].endswith("operator-user-access.bicep")
    assert report["scope"] == vm["id"]
    assert report["humanSignInVerified"] is False


@pytest.mark.parametrize("problem", ["disabled", "guest", "wrong-user", "no-approval"])
def test_login_grant_rejects_unapproved_or_invalid_accounts_before_mutation(approved_user, problem):
    user, _, calls, _ = approved_user
    approval = "explicit-user-approval"
    if problem == "disabled":
        user["accountEnabled"] = False
    elif problem == "guest":
        user["userType"] = "Guest"
    elif problem == "wrong-user":
        user["userPrincipalName"] = "another@example.test"
    else:
        approval = ""
    with pytest.raises(ValueError):
        access.deploy({}, "operator@example.test", approval)
    assert not calls


def test_login_grant_does_not_accept_broader_scope_readback(approved_user):
    _, assignment, _, _ = approved_user
    assignment["scope"] = f"/subscriptions/{access.lifecycle.SUBSCRIPTION}"
    with pytest.raises(RuntimeError, match="Exact VM-scoped"):
        access.deploy({}, "operator@example.test", "explicit-user-approval")
