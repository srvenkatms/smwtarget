import pytest

import lifecycle
import vpn_access


def test_azure_owner_global_reader_cannot_mutate_vpn_application(monkeypatch):
    manifest = {"approvalReference": "test-only-full-approval",
                "vpnApplicationApprovalReference": "test-only-tenant-app-approval"}
    monkeypatch.setattr(lifecycle, "context", lambda: {"user": {"type": "user"}})
    calls = []
    def azure(*args):
        calls.append(args)
        assert args[:3] == ("rest", "--method", "get")
        return {"value": [{"roleTemplateId": "f2ef992c-3afb-46b9-b7cf-a126ee74c451"}]}
    monkeypatch.setattr(lifecycle, "az", azure)
    with pytest.raises(ValueError, match="Cloud Application Administrator"):
        vpn_access.deploy(manifest)
    assert len(calls) == 1


def test_vpn_setup_does_not_overwrite_an_unrelated_existing_app(monkeypatch):
    manifest = {"approvalReference": "test-only-full-approval",
                "vpnApplicationApprovalReference": "test-only-tenant-app-approval",
                "operatorGroupObjectId": "33333333-2222-4333-8444-555555555555",
                "administratorGroupObjectId": "44444444-2222-4333-8444-555555555555"}
    monkeypatch.setattr(lifecycle, "context", lambda: {"user": {"type": "user"}})
    monkeypatch.setattr(vpn_access, "collection", lambda path: (
        [{"roleTemplateId": "158c047a-c907-4556-b7ef-446551a6b5f7"}] if path.startswith("/me/")
        else [{"notes": "another project's app"}]))
    monkeypatch.setattr(vpn_access, "get", lambda path: {"securityEnabled": True})
    monkeypatch.setattr(lifecycle, "az", lambda *args: pytest.fail("No mutation or deployment allowed"))
    with pytest.raises(ValueError, match="no changes attempted"):
        vpn_access.deploy(manifest)


@pytest.fixture
def access(monkeypatch):
    audience = "11111111-2222-4333-8444-555555555555"
    principal = "22222222-2222-4333-8444-555555555555"
    groups = ["33333333-2222-4333-8444-555555555555", "44444444-2222-4333-8444-555555555555"]
    app = {"uniqueName": "smwtarget-phase1-human-vpn", "signInAudience": "AzureADMyOrg",
           "identifierUris": ["api://" + audience],
           "api": {"requestedAccessTokenVersion": 1,
                   "oauth2PermissionScopes": [{"id": "scope", "value": "VPN.Access",
                                              "type": "Admin", "isEnabled": True}],
                   "preAuthorizedApplications": [{"appId": "c632b3df-fb67-4d84-bdcf-b95ad541b5c8",
                                                 "delegatedPermissionIds": ["scope"]}]},
           "appRoles": [{"id": "role", "value": "VPN.User", "allowedMemberTypes": ["User"], "isEnabled": True}]}
    sp = {"appId": audience, "appRoleAssignmentRequired": True, "accountEnabled": True}
    assigned = [{"principalId": group, "principalType": "Group", "appRoleId": "role", "resourceId": principal}
                for group in groups]
    monkeypatch.setattr(lifecycle, "context", lambda: None)
    monkeypatch.setattr(vpn_access, "get", lambda path: sp)
    monkeypatch.setattr(vpn_access, "collection", lambda path: assigned if path.endswith("appRoleAssignedTo") else [app])
    values = {"expectedTenant": lifecycle.TENANT, "expectedSubscription": lifecycle.SUBSCRIPTION,
              "audience": audience, "servicePrincipalId": principal}
    monkeypatch.setattr(lifecycle, "az", lambda *args: {"properties": {
        "provisioningState": "Succeeded", "outputs": {key: {"value": value} for key, value in values.items()}}})
    return {"operatorGroupObjectId": groups[0], "administratorGroupObjectId": groups[1]}, app, sp, assigned


def test_group_assignment_receipt_is_not_live_mfa_acceptance(access):
    manifest, _, _, _ = access
    receipt = vpn_access.verify(manifest)
    assert receipt["groupAssignmentVerified"] is True
    assert receipt["liveVpnMfaSignInVerified"] is False
    assert receipt["tenantPolicyChanged"] is False


@pytest.mark.parametrize("mismatch", ["publisher", "assignment-optional", "client-scope", "app-secret"])
def test_vpn_access_rejects_broader_or_credentialed_configuration(access, mismatch):
    manifest, app, sp, assignments = access
    if mismatch == "publisher":
        assignments.append({**assignments[0], "principalId": "55555555-2222-4333-8444-555555555555"})
    elif mismatch == "assignment-optional":
        sp["appRoleAssignmentRequired"] = False
    elif mismatch == "client-scope":
        app["api"]["preAuthorizedApplications"].append({"appId": "foreign", "delegatedPermissionIds": ["scope"]})
    else:
        app["passwordCredentials"] = [{"keyId": "unexpected"}]
    with pytest.raises(ValueError):
        vpn_access.verify(manifest)
