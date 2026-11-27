import copy
from types import SimpleNamespace

import pytest

import evidence_preflight as preflight
import lifecycle
import session_lifecycle
import vpn_access

READER = "11111111-1111-4111-8111-111111111111"
PREMIUM = "22222222-2222-4222-8222-222222222222"


@pytest.fixture
def readiness(monkeypatch):
    manifest = {**lifecycle.CONFIG, "location": "westus3", "approvalReference": "fixture",
                "prerequisites": {key: True for key in lifecycle.APPROVALS},
                "evidencePortal": {
                    "readerObjectId": READER, "approvalReference": "fixture hosting approval",
                    "readerApprovalReference": "fixture one-reader approval",
                    "runtimeAccessApprovalReference": "fixture scoped role approval",
                    "consentApprovalReference": "fixture own API scope approval",
                    "runtimeDigest": "sha256:" + "a" * 64,
                }}
    tags = {"managedBy": "smwtarget", "environment": lifecycle.CONFIG["environment"], "approval": "fixture"}
    resources = [
        {"id": f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}/providers/{kind}/{name}",
         "name": name, "type": kind, "location": "westus3", "tags": dict(tags)}
        for kind, name in (("Microsoft.OperationalInsights/workspaces", "fixture-law"),
                           ("Microsoft.ContainerRegistry/registries", "fixtureregistry"))
    ]
    policy = {"state": "enabled", "conditions": {
        "applications": {"includeApplications": ["All"], "excludeApplications": []},
        "users": {"includeUsers": ["All"], "excludeUsers": [], "excludeRoles": [], "excludeGroups": []},
        "clientAppTypes": ["all"], "signInRiskLevels": [],
    }, "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}
    controls = {"registered": False, "admin": False, "licensed": True, "policy": policy,
                "credential": False, "graphFailure": False, "canCreateApps": True, "userType": "Member"}

    def az(*args):
        if args[:2] == ("group", "show"):
            return {"name": args[args.index("--name") + 1], "location": "westus3", "tags": dict(tags)}
        if args[:2] == ("resource", "list"):
            return resources if args[args.index("--resource-group") + 1] == lifecycle.GROUPS[1] else []
        if args[:2] == ("provider", "show"):
            return {"registrationState": "Registered" if controls["registered"] else "NotRegistered"}
        pytest.fail(f"Read-only readiness must not call {args}")

    def collection(path):
        if controls["graphFailure"]:
            raise RuntimeError("fixture Graph unavailable")
        if path.endswith("/microsoft.graph.directoryRole"):
            return [{"roleTemplateId": "158c047a-c907-4556-b7ef-446551a6b5f7"}] if controls["admin"] else []
        if path.startswith("/applications?"):
            return ([{"notes": "managedBy=smwtarget; environment=swutgt-authentication;",
                      "signInAudience": "AzureADMyOrg", "passwordCredentials": [{"keyId": "unexpected"}]}]
                    if controls["credential"] else [])
        if path == "/identity/conditionalAccess/policies":
            return [controls["policy"]]
        if path == "/subscribedSkus":
            return [{"capabilityStatus": "Enabled", "servicePlans": [{
                "servicePlanId": PREMIUM, "servicePlanName": "AAD_PREMIUM_P2",
                "provisioningStatus": "Success"}]}]
        pytest.fail(f"Unexpected Graph inventory {path}")

    def get(path):
        if path == "/policies/authorizationPolicy":
            return {"defaultUserRolePermissions": {"allowedToCreateApps": controls["canCreateApps"]}}
        if path == "/me?$select=userType":
            return {"userType": controls["userType"]}
        assert path.startswith("/users/" + READER + "?")
        return {"id": READER, "accountEnabled": True,
                "assignedPlans": [{"servicePlanId": PREMIUM, "capabilityStatus": "Enabled"}]
                if controls["licensed"] else []}

    monkeypatch.setattr(session_lifecycle, "source", lambda: "a" * 40)
    monkeypatch.setattr(lifecycle, "context", lambda: {"user": {"type": "user"}})
    monkeypatch.setattr(lifecycle, "az", az)
    monkeypatch.setattr(vpn_access, "collection", collection)
    monkeypatch.setattr(vpn_access, "get", get)
    return SimpleNamespace(manifest=manifest, resources=resources, controls=controls)


def cost_policy():
    return {"billingHours": 720, "sessions": 2, "sessionHours": 8, "rebuildHours": 2,
            "retainedMonthlyUSD": 700, "sessionHourlyUSD": 2, "rebuildHourlyUSD": 2,
            "additionalMonthlyUSD": 50, "costCoverageReviewed": True, "estimateReference": "fixture only"}


def test_readiness_reports_actual_blockers_without_grants_or_mutations(readiness):
    result = preflight.inspect(readiness.manifest, cost_policy())
    assert result["deploymentAuthorized"] is False and result["azureChanged"] is False
    assert result["readerMfaVerified"] is True and result["readerPremiumLicenseVerified"] is True
    assert result["applicationAdministratorActive"] is False
    assert result["applicationRegistrationAllowed"] is True
    assert result["foundations"]["workspace"]["name"] == "fixture-law"
    assert any("Microsoft.App" in item for item in result["blockers"])
    assert any("assignment authority" in item for item in result["blockers"])
    assert not any("application-registration authority" in item for item in result["blockers"])
    assert any("published image/source" in item for item in result["blockers"])


@pytest.mark.parametrize("change", ["riskOnly", "reportOnly", "excludedReader", "alternativeGrant"])
def test_conditional_or_bypassable_mfa_is_not_accepted(readiness, change):
    policy = readiness.controls["policy"]
    if change == "riskOnly":
        policy["conditions"]["signInRiskLevels"] = ["high"]
    elif change == "reportOnly":
        policy["state"] = "enabledForReportingButNotEnforced"
    elif change == "excludedReader":
        policy["conditions"]["users"]["excludeUsers"] = [READER]
    else:
        policy["grantControls"]["builtInControls"] = ["mfa", "compliantDevice"]
    result = preflight.inspect(readiness.manifest, cost_policy())
    assert result["readerMfaVerified"] is False
    assert any("MFA" in item for item in result["blockers"])


def test_role_exclusion_and_missing_assigned_license_are_not_hidden(readiness):
    readiness.controls["admin"] = True
    readiness.controls["licensed"] = False
    readiness.controls["policy"]["conditions"]["users"]["excludeRoles"] = [
        "158c047a-c907-4556-b7ef-446551a6b5f7"]
    result = preflight.inspect(readiness.manifest, cost_policy())
    assert result["applicationAdministratorActive"] is True
    assert result["readerMfaVerified"] is False and result["readerPremiumLicenseVerified"] is False


def test_unreviewed_cost_or_old_waiver_remains_a_deployment_blocker(readiness):
    costs = cost_policy()
    costs["costCoverageReviewed"] = False
    result = preflight.inspect(readiness.manifest, costs)
    assert result["costEstimate"]["budgetComparison"] == "inputs-not-reviewed"
    assert any("within-budget" in item for item in result["blockers"])
    costs["costCoverageReviewed"] = True
    readiness.manifest["costApproval"] = {"mode": "disposable-without-cost-ceiling"}
    assert any("waiver" in item for item in preflight.inspect(readiness.manifest, costs)["blockers"])


def test_foreign_manifest_fails_before_live_access(readiness, monkeypatch):
    manifest = copy.deepcopy(readiness.manifest)
    manifest["subscriptionId"] = "33333333-3333-4333-8333-333333333333"
    monkeypatch.setattr(lifecycle, "context", lambda: pytest.fail("No Azure access for foreign scope"))
    with pytest.raises(ValueError, match="exact active target"):
        preflight.inspect(manifest)


def test_foreign_foundation_and_credentialled_registration_are_rejected(readiness):
    readiness.resources[0]["tags"]["managedBy"] = "other"
    with pytest.raises(ValueError, match="ownership"):
        preflight.inspect(readiness.manifest)
    readiness.resources[0]["tags"]["managedBy"] = "smwtarget"
    readiness.controls["credential"] = True
    with pytest.raises(ValueError, match="credential-free"):
        preflight.inspect(readiness.manifest)


def test_graph_failure_is_not_an_empty_or_successful_inventory(readiness):
    readiness.controls["graphFailure"] = True
    with pytest.raises(RuntimeError, match="Graph unavailable"):
        preflight.inspect(readiness.manifest)


@pytest.mark.parametrize("user_type,allowed", [("Member", False), ("Guest", True)])
def test_default_user_creation_requires_member_and_enabled_policy(readiness, user_type, allowed):
    readiness.controls["userType"] = user_type
    readiness.controls["canCreateApps"] = allowed
    result = preflight.inspect(readiness.manifest)
    assert result["applicationRegistrationAllowed"] is False
    assert any("application-registration authority" in item for item in result["blockers"])


def test_application_admin_can_register_when_default_user_creation_is_disabled(readiness):
    readiness.controls["admin"] = True
    readiness.controls["canCreateApps"] = False
    assert preflight.inspect(readiness.manifest)["applicationRegistrationAllowed"] is True
