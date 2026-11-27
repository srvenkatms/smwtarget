import copy
import json
from types import SimpleNamespace

import pytest

import evidence_registration as registration
import lifecycle

OWNER = "11111111-1111-4111-8111-111111111111"
APPROVAL = "fixture:two-owned-applications"


@pytest.fixture
def target(monkeypatch, tmp_path):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("TARGET_BICEP_DIRECTORY", raising=False)
    control = {"apps": {}, "owners": [OWNER], "principal": False, "failure": False,
               "outputMismatch": False, "calls": [], "authorized": True}
    manifest = {**lifecycle.CONFIG, "location": lifecycle.CONFIG["preferredLocation"]}

    def app(name):
        index = list(registration.APPLICATIONS).index(name) + 2
        return {"uniqueName": name, "displayName": registration.APPLICATIONS[name],
                "notes": f"managedBy=smwtarget; environment=swutgt-authentication; approval={APPROVAL}",
                "signInAudience": "AzureADMyOrg",
                "id": str(index) * 8 + "-2222-4222-8222-" + str(index) * 12,
                "appId": str(index + 2) * 8 + "-2222-4222-8222-" + str(index + 2) * 12}

    def collection(path):
        if path.startswith("/applications?$filter="):
            name = path.split("'")[1]
            return [copy.deepcopy(control["apps"][name])] if name in control["apps"] else []
        if path.endswith("/owners"):
            return [{"id": value} for value in control["owners"]]
        if path.startswith("/servicePrincipals?$filter="):
            return [{"id": "unexpected"}] if control["principal"] else []
        pytest.fail(f"Unexpected Graph collection {path}")

    def az(*args):
        assert args[:3] == ("deployment", "sub", "create")
        assert args[args.index("--template-file") + 1].endswith("evidence-registration.bicep")
        assert f"ownerObjectId={OWNER}" in args and "creationApproved=true" in args
        control["calls"].append(args)
        control["apps"] = {name: app(name) for name in registration.APPLICATIONS}
        if control["failure"]:
            control["apps"].pop("smwtarget-evidence-portal")
            raise RuntimeError("fixture partial Graph deployment failure")
        return {"properties": {"provisioningState": "Succeeded", "outputs": {
            "expectedTenant": {"value": lifecycle.TENANT},
            "expectedSubscription": {"value": lifecycle.SUBSCRIPTION},
            "apiAppId": {"value": OWNER if control["outputMismatch"] else control["apps"]["smwtarget-evidence-api"]["appId"]},
            "spaAppId": {"value": control["apps"]["smwtarget-evidence-portal"]["appId"]},
        }}}

    monkeypatch.setattr(registration.session_lifecycle, "source", lambda: "a" * 40)
    monkeypatch.setattr(lifecycle, "context", lambda: {"user": {"type": "user"}})
    monkeypatch.setattr(registration.evidence_preflight, "registration_authority",
                        lambda: (False, control["authorized"]))
    monkeypatch.setattr(registration.vpn_access, "get", lambda path: {"id": OWNER})
    monkeypatch.setattr(registration.vpn_access, "collection", collection)
    monkeypatch.setattr(lifecycle, "az", az)
    return SimpleNamespace(control=control, manifest=manifest, app=app, receipt=tmp_path / "receipt.json")


def deploy(target, **kwargs):
    return registration.deploy(kwargs.get("manifest", target.manifest), APPROVAL,
                               kwargs.get("confirmation", registration.confirmation()), target.receipt)


def test_creates_only_two_owned_apps_and_verifies_actual_ids(target):
    result = deploy(target)
    assert len(target.control["calls"]) == 1
    assert set(result["applications"]) == set(registration.APPLICATIONS)
    assert result["status"] == "registrations-verified"
    assert all(app["creatorOwnershipVerified"] for app in result["applications"].values())
    assert not any(result[key] for key in (
        "hostingDeployed", "consentGranted", "readerAssigned", "runtimeRolesGranted", "tenantPolicyChanged"))
    assert json.loads(target.receipt.read_text()) == result
    assert OWNER not in target.receipt.read_text()
    deploy(target)
    assert len(target.control["calls"]) == 1


@pytest.mark.parametrize("guard", ["scope", "confirmation", "authority"])
def test_unapproved_or_foreign_request_never_mutates(target, guard):
    args = {}
    if guard == "scope":
        args["manifest"] = {**target.manifest, "tenantId": OWNER}
    elif guard == "confirmation":
        args["confirmation"] = "deploy everything"
    else:
        target.control["authorized"] = False
    with pytest.raises(ValueError):
        deploy(target, **args)
    assert not target.control["calls"] and not target.receipt.exists()


@pytest.mark.parametrize("drift", ["credential", "foreign", "permissions", "owner", "principal"])
def test_existing_non_scaffold_or_foreign_ownership_cannot_be_overwritten(target, drift):
    name = "smwtarget-evidence-api"
    target.control["apps"][name] = target.app(name)
    if drift == "credential":
        target.control["apps"][name]["passwordCredentials"] = [{"keyId": "unexpected"}]
    elif drift == "foreign":
        target.control["apps"][name]["notes"] = "managedBy=other"
    elif drift == "permissions":
        target.control["apps"][name]["requiredResourceAccess"] = [{"resourceAppId": OWNER}]
    elif drift == "owner":
        target.control["owners"] = []
    else:
        target.control["principal"] = True
    with pytest.raises(ValueError):
        deploy(target)
    assert not target.control["calls"]


def test_partial_failure_is_recorded_without_deleting_or_faking_success(target):
    target.control["failure"] = True
    with pytest.raises(RuntimeError, match="partial Graph"):
        deploy(target)
    assert json.loads(target.receipt.read_text())["status"] == "registration-failed"
    assert len(target.control["apps"]) == 1
    target.control["failure"] = False
    assert deploy(target)["status"] == "registrations-verified"


def test_iac_output_mismatch_cannot_be_reported_as_verified(target):
    target.control["outputMismatch"] = True
    with pytest.raises(ValueError, match="IaC deployment outputs"):
        deploy(target)
    assert json.loads(target.receipt.read_text())["status"] == "registration-failed"
