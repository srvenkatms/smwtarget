from copy import deepcopy
import uuid

import pytest

import target_role_groups as groups

OWNER = "11111111-1111-4111-8111-111111111111"
MEMBER = "22222222-2222-4222-8222-222222222222"
SOURCE = "a" * 40


class Directory:
    def __init__(self):
        self.calls = []
        self.apps = {name: {"id": str(index), "appId": f"app-{index}", "uniqueName": name,
                           "notes": "managedBy=smwtarget;", "signInAudience": "AzureADMyOrg",
                           "appRoles": []}
                     for index, name in enumerate(groups.APPLICATIONS)}
        self.pages = {}
        self.licensed = True
        self.conflict = False

    def invoke(self, *args, **kwargs):
        self.calls.append(args)
        assert args[:3] == ("rest", "--method", "get")
        path = args[4].removeprefix("https://graph.microsoft.com/v1.0")
        if path in self.pages:
            return deepcopy(self.pages[path])
        if path.startswith("/applications?"):
            return {"value": [deepcopy(app) for name, app in self.apps.items() if f"'{name}'" in path]}
        if path.endswith("/owners"):
            return {"value": [{"id": OWNER}]}
        if path.startswith("/groups?"):
            return {"value": [{"id": "conflict"}] if self.conflict else []}
        if path.endswith("/licenseDetails"):
            return {"value": [{"servicePlans": [{"servicePlanName": "AAD_PREMIUM",
                                                "provisioningStatus": "Success" if self.licensed else "Disabled"}]}]}
        if path.startswith("/users/"):
            return {"id": MEMBER, "accountEnabled": True, "userType": "Member"}
        if path.startswith("/me?"):
            return {"id": OWNER}
        if path.startswith("/servicePrincipals?"):
            return {"value": [{"id": path, "appRoleAssignmentRequired": True, "accountEnabled": True}]}
        pytest.fail("Unexpected directory query: " + path)


def test_preparation_is_read_only_and_refuses_unlicensed_members_or_existing_groups(tmp_path, monkeypatch):
    monkeypatch.setattr(groups, "source", lambda: SOURCE)
    directory = Directory()
    directory.licensed = False
    with pytest.raises(ValueError, match="licensing"):
        groups.prepare(directory, tmp_path, [MEMBER])
    assert not (tmp_path / "plan.json").exists()
    directory.licensed = True
    directory.conflict = True
    with pytest.raises(ValueError, match="reconcile"):
        groups.prepare(directory, tmp_path, [MEMBER])
    directory.conflict = False
    plan = groups.prepare(directory, tmp_path, [MEMBER])
    assert plan["fullMemberObjectIds"] == [MEMBER]
    assert not plan["consentChanges"] and not plan["azureRolesChanged"]
    with pytest.raises(ValueError, match="confirmation"):
        groups.apply(directory, plan, tmp_path, "wrong confirmation")
    assert not (tmp_path / "submission.json").exists()
    plan["sourceSha"] = "b" * 40
    with pytest.raises(ValueError, match="source"):
        groups.apply(directory, plan, tmp_path, groups.CONFIRMATION)


def test_preparation_rejects_foreign_or_incomplete_directory_results(tmp_path, monkeypatch):
    monkeypatch.setattr(groups, "source", lambda: SOURCE)
    directory = Directory()
    directory.apps[groups.APPLICATIONS[0]]["notes"] = "not managed by Target"
    with pytest.raises(ValueError, match="owned"):
        groups.prepare(directory, tmp_path, [MEMBER])
    directory = Directory()
    directory.pages["/users/" + MEMBER + "/licenseDetails"] = {
        "value": [], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}
    with pytest.raises(ValueError, match="complete bounded"):
        groups.prepare(directory, tmp_path, [MEMBER])
    assert not (tmp_path / "submission.json").exists()


def test_readback_requires_exact_members_roles_and_unchanged_application_properties(tmp_path, monkeypatch):
    monkeypatch.setattr(groups, "source", lambda: SOURCE)
    directory = Directory()
    plan = groups.prepare(directory, tmp_path, [MEMBER])
    api = directory.apps[groups.APPLICATIONS[0]]
    for index, (unique, display, value) in enumerate(groups.GROUPS):
        role_id = str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
            groups.lifecycle.TENANT + "-" + ("smwtarget-approver-publisher" if index == 0 else "smwtarget-approver")))
        api["appRoles"].append({"allowedMemberTypes": ["User"], "description": "Fixture role",
            "displayName": value, "id": role_id, "isEnabled": True, "value": value})
        group_id = f"group-{index}"
        directory.pages[f"/groups?$filter=uniqueName%20eq%20'{unique}'"] = {"value": [{
            "id": group_id, "displayName": display, "securityEnabled": True, "mailEnabled": False,
            "isAssignableToRole": False, "description": "managedBy=smwtarget;"}]}
        directory.pages[f"/groups/{group_id}/members"] = {"value": [{"id": MEMBER}] if index == 0 else []}
        directory.pages[f"/groups/{group_id}/appRoleAssignments"] = {"value": [
            {"resourceId": plan["principals"]["app-0"]["id"], "appRoleId": role_id},
            {"resourceId": plan["principals"]["app-1"]["id"],
             "appRoleId": "00000000-0000-0000-0000-000000000000"}]}
        if index == 0:
            directory.pages[f"/groups/{group_id}/appRoleAssignments"]["value"].append({
                "resourceId": plan["principals"]["app-0"]["id"],
                "appRoleId": str(uuid.uuid5(uuid.UUID("11fb06fb-712d-4ddd-98c7-e71bbd588830"),
                    groups.lifecycle.TENANT + "-smwtarget-evidence-reader"))})
    assert groups.verify(directory, plan, tmp_path)["status"] == "verified"
    full_assignments = directory.pages["/groups/group-0/appRoleAssignments"]["value"]
    reader_assignment = full_assignments.pop()
    with pytest.raises(ValueError, match="expected Target application assignments"):
        groups.verify(directory, plan, tmp_path)
    full_assignments.append(reader_assignment)
    directory.pages["/groups/group-1/appRoleAssignments"]["value"].append(reader_assignment)
    with pytest.raises(ValueError, match="expected Target application assignments"):
        groups.verify(directory, plan, tmp_path)
    directory.pages["/groups/group-1/appRoleAssignments"]["value"].pop()
    group_pages = {}
    for unique, _, _ in groups.GROUPS:
        path = f"/groups?$filter=uniqueName%20eq%20'{unique}'"
        group_pages[path] = directory.pages.pop(path)
    recovery = tmp_path / "recovery"
    recovery.mkdir()
    resumed = groups.prepare(directory, recovery, [MEMBER], reconcile=plan)
    assert len(resumed["applications"][groups.APPLICATIONS[0]]["appRoles"]) == 2
    assert resumed["baselineApplications"][groups.APPLICATIONS[0]]["appRoles"] == []
    with pytest.raises(ValueError, match="membership"):
        groups.prepare(directory, recovery, [OWNER], reconcile=plan)
    directory.pages.update(group_pages)
    api["requiredResourceAccess"] = [{"resourceAppId": "foreign-resource"}]
    with pytest.raises(ValueError, match="unrelated"):
        groups.verify(directory, plan, tmp_path)
    del api["requiredResourceAccess"]
    directory.pages["/groups/group-1/members"] = {"value": [{"id": MEMBER}]}
    with pytest.raises(ValueError, match="membership"):
        groups.verify(directory, plan, tmp_path)
