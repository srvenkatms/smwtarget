import json
import os
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

import evidence_portal as portal
import lifecycle

READER = "11111111-1111-4111-8111-111111111111"
API = "22222222-2222-4222-8222-222222222222"
SPA = "33333333-3333-4333-8333-333333333333"
VERIFY_ACCESS = portal.verify_access
VERIFY_HOSTING = portal.verify_hosting


def test_publisher_evidence_rollout_preserves_users_and_every_other_binding():
    readers = {READER: ["utility-demo-001"], API: ["utility-demo-001"]}
    before = {"properties": {"environmentId": "owned", "workloadProfileName": "Consumption",
        "configuration": {"secrets": []}, "template": {
        "scale": {"minReplicas": 0}, "containers": [{"image": "immutable", "env": [
            {"name": "EVIDENCE_READERS", "value": json.dumps(readers)},
            {"name": "EVIDENCE_MONITORING_RUNTIME", "value": '{"enabled":true,"scheduledEnabled":false}'},
        ]}]}}}
    original = deepcopy(before)
    snapshot, paths = portal.publisher_evidence_properties(before)
    entries = snapshot["template"]["containers"][0]["env"]
    expected = {**readers, "role:Target.ApproverPublisher": ["utility-demo-001"]}
    assert json.loads(entries[0]["value"]) == expected
    assert portal.checked_evidence_readers(expected) == expected
    assert entries[1:] == original["properties"]["template"]["containers"][0]["env"][1:]
    assert snapshot["template"]["scale"] == original["properties"]["template"]["scale"]
    assert paths == {"properties.template.containers.0.env.0.value"}
    assert before == original
    assert portal.publisher_evidence_properties({"properties": snapshot}) == (snapshot, paths)


@pytest.mark.parametrize("readers", [
    {}, {READER: ["other-utility"]}, {"role:Target.ApproverPublisher": ["utility-demo-001"]},
    {READER: ["utility-demo-001"], "role:Target.Approver": ["utility-demo-001"]},
])
def test_evidence_rollout_rejects_scope_expansion_and_loss_of_explicit_users(readers):
    with pytest.raises(ValueError):
        portal.checked_evidence_readers(readers)


def test_evidence_alignment_cannot_be_combined_with_synthetic_activation():
    with pytest.raises(ValueError, match="separate reviewed"):
        portal.rollout_current_generation(None, None, None, enable_publisher_evidence=True, synthetic_settings={})


def test_utility_sync_scope_then_activation_preserves_demo_and_existing_principals():
    role = "role:Target.ApproverPublisher"
    grants = {role: {"utility-demo-001": ["view", "edit", "approve", "publish", "approve-own", "test-generate"]},
              READER: {"utility-demo-001": ["view"]}}
    runtime = {"enabled": True, "configurationVersion": 3, "scheduledEnabled": False,
               "sentinelStorageAccount": "existing", "recipient": "srvenkat@microsoft.com"}
    ingestion = {"configurationVersion": 3, "endpoint": "existing", "ruleId": "existing"}
    values = {"EVIDENCE_WORKSPACE_SESSION": "true", "EVIDENCE_CONFIGURATION_PUBLISHING": "true",
              "EVIDENCE_MONITORING_CONTEXT_ENABLED": "true",
              "EVIDENCE_CONFIGURATION_EDITORS": json.dumps(grants),
              "EVIDENCE_READERS": json.dumps({READER: ["utility-demo-001"], role: ["utility-demo-001"]}),
              "EVIDENCE_MONITORING_RUNTIME": json.dumps(runtime), "EVIDENCE_SYNTHETIC_DATA": json.dumps(ingestion)}
    before = {"properties": {
        "environmentId": "owned", "workloadProfileName": "Consumption",
        "configuration": {"secrets": [{"name": "workspace-client-secret", "keyVaultUrl":
            "https://kv-fixture.vault.azure.net/secrets/waterguard-workspace-client/" + "a" * 32, "identity": "system"}]},
        "template": {"scale": {"minReplicas": 1}, "containers": [{
            "image": "immutable", "env": [{"name": key, "value": value} for key, value in values.items()]
            + [{"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "secretRef": "workspace-client-secret"}]}]}}}
    original = deepcopy(before)
    scopes, _ = portal.utility_sync_rollout_properties(before)
    scoped = portal.portal_environment(scopes["template"]["containers"][0]["env"])
    assert "EVIDENCE_UTILITY_SYNC" not in scoped
    assert json.loads(scoped["EVIDENCE_CONFIGURATION_EDITORS"])[role]["utility-sync"] == grants[role]["utility-demo-001"]
    assert json.loads(scoped["EVIDENCE_READERS"])[READER] == ["utility-demo-001"]
    assert json.loads(scoped["EVIDENCE_READERS"])[role] == ["utility-demo-001", "utility-sync"]
    configured = {
        "configurationVersion": 1, "monitoring": {key: value for key, value in runtime.items()
                                                if key != "sentinelStorageAccount"},
        "synthetic": {**ingestion, "configurationVersion": 1},
        "followup": {"enabled": True, "configurationVersion": 1, "dailyLimit": 2,
                     "activatedAt": "2026-12-29T22:00:00Z"}}
    configured["monitoring"].update(configurationVersion=1, scheduledEnabled=True, notificationsEnabled=True)
    activated, _ = portal.utility_sync_rollout_properties({"properties": scopes}, configured)
    after = portal.portal_environment(activated["template"]["containers"][0]["env"])
    assert json.loads(after["EVIDENCE_UTILITY_SYNC"]) == configured
    assert after["EVIDENCE_MONITORING_RUNTIME"] == values["EVIDENCE_MONITORING_RUNTIME"]
    assert after["EVIDENCE_SYNTHETIC_DATA"] == values["EVIDENCE_SYNTHETIC_DATA"]
    assert before == original
    assert portal.generation_rollout_features(after)["utilitySync"] == configured
    with pytest.raises(ValueError, match="reinitialized"):
        portal.utility_sync_rollout_properties({"properties": activated}, configured)
    for field in ("recipient", "sentinelStorageAccount"):
        changed = deepcopy(configured)
        changed["monitoring"][field] = "unapproved"
        with pytest.raises(ValueError):
            portal.utility_sync_rollout_properties(before, changed)
    with pytest.raises(ValueError, match="separate reviewed"):
        portal.rollout_current_generation(None, None, None, enable_utility_sync_scopes=True,
                                         enable_publisher_evidence=True)


@pytest.mark.parametrize("damage", [None, "principal", "workspace", "native-scope", "third-utility", "wrong-path", "role"])
def test_utility_sync_query_preview_cannot_broaden_existing_assignment(damage):
    predicate = ("@Resource[Microsoft.OperationalInsights/workspaces/tables/record:"
                 "UtilityId<$key_case_sensitive$>] StringEquals 'utility-demo-001'")
    condition = "((table == 'TargetEvidence_CL' AND " + predicate + ") OR existing_native_resource_filter)"
    identifier = (
        f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
        "/providers/Microsoft.OperationalInsights/workspaces/law-target-fixture"
        "/providers/Microsoft.Authorization/roleAssignments/11111111-2222-4333-8444-555555555555")
    before = {"id": identifier, "properties": {
        "principalId": READER, "roleDefinitionId": "existing-conditional-query-role",
        "conditionVersion": "2.0", "condition": condition}}
    after = deepcopy(before)
    after["properties"]["condition"] = condition.replace(
        predicate, "(" + predicate + " OR " + predicate.replace("utility-demo-001", "utility-sync") + ")")
    change = {"resourceId": identifier, "changeType": "Modify", "after": after,
              "delta": [{"path": "properties.condition", "propertyChangeType": "Modify"}]}
    if damage in ("principal", "role"):
        after["properties"]["principalId" if damage == "principal" else "roleDefinitionId"] = "foreign"
    elif damage == "workspace":
        change["resourceId"] = identifier.replace("law-target-fixture", "law-target-unrelated")
    elif damage in ("native-scope", "third-utility"):
        after["properties"]["condition"] = after["properties"]["condition"].replace(
            "existing_native_resource_filter" if damage == "native-scope" else "utility-sync",
            "true" if damage == "native-scope" else "utility-other")
    elif damage == "wrong-path":
        change["delta"].append({"path": "properties.roleDefinitionId", "propertyChangeType": "Modify"})
    assert portal.utility_sync_query_change(change, before, READER, "law-target-fixture") is (damage is None)


def test_synthetic_rollout_adds_only_opted_in_lab_permission_and_exact_endpoint():
    configured = {"endpoint": "https://dce-target-ya5d.westus3-1.ingest.monitor.azure.com",
                  "ruleId": "dcr-" + "a" * 32, "configurationVersion": 3}
    grants = {"role:Target.ApproverPublisher": {"utility-demo-001": ["view", "edit", "publish"]},
              READER: {"utility-other": ["view"]}}
    before = {"properties": {
        "environmentId": "owned", "workloadProfileName": "Consumption", "configuration": {"secrets": []},
        "template": {"scale": {"minReplicas": 1}, "containers": [{
            "image": "immutable", "env": [
                {"name": "EVIDENCE_CONFIGURATION_EDITORS", "value": json.dumps(grants)},
                {"name": "EVIDENCE_MONITORING_RUNTIME", "value": '{"enabled":true,"scheduledEnabled":false}'},
            ]}]}}}
    original = deepcopy(before)
    snapshot, paths = portal.synthetic_rollout_properties(before, configured)
    entries = snapshot["template"]["containers"][0]["env"]
    actual = json.loads(entries[0]["value"])
    assert actual["role:Target.ApproverPublisher"]["utility-demo-001"] == ["view", "edit", "publish", "test-generate"]
    assert actual[READER] == grants[READER]
    assert entries[1] == before["properties"]["template"]["containers"][0]["env"][1]
    assert json.loads(entries[2]["value"]) == configured
    assert "properties.template.containers.0.env.2" in paths
    assert before == original
    with pytest.raises(ValueError, match="not replayed"):
        portal.synthetic_rollout_properties({"properties": snapshot}, configured)


@pytest.mark.parametrize("damage", [None, "principal", "role", "scope", "type", "unsupported"])
def test_synthetic_grant_preview_accepts_only_existing_identity_and_exact_dcr_write_scope(damage):
    change = {"changeType": "Create", "resourceId": (
        f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
        "/providers/Microsoft.Insights/dataCollectionRules/dcr-target-evidence"
        "/providers/Microsoft.Authorization/roleAssignments/11111111-2222-4333-8444-555555555555"),
        "after": {"properties": {"principalId": READER, "roleDefinitionId": (
            f"/subscriptions/{lifecycle.SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/"
            "3913510d-42f4-4e42-8a64-420c390055eb")}}}
    if damage in ("principal", "role", "type"):
        change["after"]["properties"][{"principal": "principalId", "role": "roleDefinitionId",
                                       "type": "principalType"}[damage]] = "foreign"
    elif damage == "scope":
        change["resourceId"] = change["resourceId"].replace("dcr-target-evidence", "unrelated")
    elif damage == "unsupported":
        change["changeType"] = "Unsupported"
    assert portal.synthetic_ingestion_change(change, READER) is (damage is None)


def test_image_rollout_preserves_paused_runtime_budgets_and_context_grants():
    runtime = {"enabled": False, "agentVersion": "7", "configurationVersion": 3,
               "budget": {"maximumCases": 1}}
    editors = {READER: {"utility-demo-001": ["view", "edit"]}}
    result = portal.generation_rollout_features({
        "EVIDENCE_CONFIGURATION_EDITORS": json.dumps(editors),
        "EVIDENCE_CONFIGURATION_PUBLISHING": "true",
        "EVIDENCE_MONITORING_CONTEXT_ENABLED": "true",
        "EVIDENCE_MONITORING_RUNTIME": json.dumps(runtime),
        "EVIDENCE_NATIVE_SECURITY": '{"workspaceName":"law-target-fixture"}',
    })
    assert result["monitoringRuntime"] == runtime
    assert result["configurationEditors"] == editors
    assert result["enableConfigurationPublishing"] is True
    assert result["enableMonitoringContext"] is True
    assert result["nativeSecurity"]["workspaceName"] == "law-target-fixture"


@pytest.mark.parametrize("variables", [
    {"UNRECOGNIZED_ACTIVE_FEATURE": "true"},
    {"EVIDENCE_MONITORING_RUNTIME": "[]"},
    {"EVIDENCE_MONITORING_CONTEXT_ENABLED": "false"},
])
def test_image_rollout_rejects_environment_it_cannot_preserve(variables):
    with pytest.raises(ValueError):
        portal.generation_rollout_features(variables)


def test_image_rollout_preview_rejects_changes_to_existing_runtime_settings():
    delta = {"path": "properties.template.containers", "children": [
        {"path": "0", "children": [{"path": "image", "propertyChangeType": "Modify"}]}]}
    change = {"changeType": "Modify", "delta": [delta]}
    assert portal.image_only_rollout_change(change)
    change["delta"].append({
        "path": "properties.template.containers[0].resources.ephemeralStorage",
        "propertyChangeType": "NoEffect", "before": None, "after": "1Gi"})
    assert portal.image_only_rollout_change(change)
    delta["children"][0]["children"].append(
        {"path": "env", "propertyChangeType": "Delete"})
    assert not portal.image_only_rollout_change(change)
    assert not portal.image_only_rollout_change({"changeType": "Modify"})
    assert portal.rollout_change_paths({"delta": None}) == set()


@pytest.mark.parametrize("enabled", [False, True])
def test_sentinel_monitoring_wiring_preserves_pins_notifications_identity_and_unrelated_bindings(enabled):
    runtime = {"enabled": False, "configurationVersion": 0, "agentVersion": "4",
               "agentEndpoint": "owned-agent", "notificationsEnabled": False, "recipient": "approved-recipient"}
    before = {"identity": {"principalId": READER}, "properties": {
        "environmentId": "owned-environment", "workloadProfileName": "Consumption",
        "configuration": {"secrets": [], "ingress": {"fqdn": "provider-only", "external": True}},
        "template": {"scale": {"minReplicas": 0, "maxReplicas": 1}, "containers": [{
            "image": "immutable-tested-image", "env": [
                {"name": "EVIDENCE_MONITORING_RUNTIME", "value": json.dumps(runtime)},
                {"name": "EVIDENCE_MONITORING_FOLLOWUP", "value": "unchanged-independent-gate"},
            ]}]},
    }}
    original = deepcopy(before)
    snapshot, paths = portal.sentinel_monitoring_properties(before, {
        "evidencePrincipalId": READER, "storageAccount": "sttgtyrdoxikwabeak",
        "workerSettings": {"worker": {"configurationVersion": 3}},
    }, enabled=enabled)
    configured = json.loads(snapshot["template"]["containers"][0]["env"][0]["value"])
    assert configured == {**runtime, "enabled": enabled, "configurationVersion": 3,
                          "sentinelStorageAccount": "sttgtyrdoxikwabeak", "scheduledEnabled": False}
    assert before == original
    assert snapshot["template"]["containers"][0]["env"][1] == before["properties"]["template"]["containers"][0]["env"][1]
    assert snapshot["template"]["scale"]["minReplicas"] == (1 if enabled else 0)
    assert "properties.template.containers.0.env.0.value" in paths
    assert ("properties.template.scale.minReplicas" in paths) is enabled


def test_image_rollout_snapshot_preserves_native_defaults_without_mutating_current_settings():
    before = {"properties": {
        "environmentId": "owned-environment", "workloadProfileName": "Consumption",
        "latestReadyRevisionName": "provider-only-read-metadata",
        "configuration": {"ingress": {"fqdn": "provider-only-hostname",
                                     "traffic": [{"latestRevision": True, "weight": 100}]}},
        "template": {"scale": {"cooldownPeriod": 300, "pollingInterval": 30},
                     "containers": [{"image": "old-pinned-image", "env": [
                         {"name": "EVIDENCE_MONITORING_RUNTIME", "value": '{"enabled":false}'}],
                         "probes": [{"type": "Liveness"}, {"type": "Startup"}]}]}}}
    original = deepcopy(before)
    snapshot = portal.generation_rollout_properties(before)
    assert snapshot["template"] == before["properties"]["template"]
    assert snapshot["configuration"]["ingress"]["traffic"] == [{"latestRevision": True, "weight": 100}]
    assert "fqdn" not in snapshot["configuration"]["ingress"]
    assert "latestReadyRevisionName" not in snapshot
    snapshot["template"]["containers"][0]["image"] = "new-pinned-image"
    assert before == original
    before["properties"]["configuration"]["secrets"] = [{"name": "cannot-read-back-secret-value"}]
    with pytest.raises(ValueError, match="Key Vault reference"):
        portal.generation_rollout_properties(before)


def test_workspace_activation_and_later_image_rollout_preserve_only_protected_secret_references():
    uri = "https://kv-target-fixture.vault.azure.net/secrets/waterguard-workspace-client/" + "a" * 32
    before = {"properties": {
        "environmentId": "owned", "workloadProfileName": "Consumption",
        "configuration": {"ingress": {"external": True}},
        "template": {"scale": {"minReplicas": 1}, "containers": [{
            "image": "unchanged-tested-image", "env": [
                {"name": "EVIDENCE_WORKSPACE_ID", "value": "fixture-workspace-guid"},
                {"name": "EVIDENCE_IQ_COSMOS_ENDPOINT", "value": "https://cosmos-target-fixture.documents.azure.com"},
                {"name": "EVIDENCE_MONITORING_RUNTIME", "value": '{"enabled":false}'},
            ]}]}}}
    original = deepcopy(before)
    snapshot, paths = portal.workspace_session_properties(before, uri)
    assert before == original
    assert snapshot["template"]["containers"][0]["image"] == "unchanged-tested-image"
    assert snapshot["template"]["scale"] == before["properties"]["template"]["scale"]
    assert snapshot["template"]["containers"][0]["env"][:3] == before["properties"]["template"]["containers"][0]["env"]
    assert snapshot["configuration"]["secrets"] == [{
        "name": "workspace-client-secret", "identity": "system", "keyVaultUrl": uri}]
    assert "properties.configuration.secrets" in paths
    assert "properties.template.containers.0.env.4.secretRef" in paths
    assert not any(path.startswith("properties.template.containers.0.env.0") for path in paths)
    assert portal.generation_rollout_properties({"properties": snapshot}) == snapshot
    variables = portal.portal_environment(snapshot["template"]["containers"][0]["env"])
    assert "EVIDENCE_WORKSPACE_CLIENT_SECRET" not in variables
    assert portal.generation_rollout_features(variables)["enableWorkspaceSession"]
    with pytest.raises(ValueError, match="not replayed"):
        portal.workspace_session_properties({"properties": snapshot}, uri)
    for damage in ("raw-value", "other-secret", "wrong-identity", "unversioned"):
        changed = deepcopy(snapshot)
        secret = changed["configuration"]["secrets"][0]
        if damage == "raw-value":
            secret["value"] = "fixture-never-a-production-credential"
        elif damage == "other-secret":
            secret["name"] = "unreviewed"
        elif damage == "wrong-identity":
            secret["identity"] = "unreviewed"
        else:
            secret["keyVaultUrl"] = uri.rsplit("/", 1)[0]
        with pytest.raises(ValueError):
            portal.generation_rollout_properties({"properties": changed})


@pytest.mark.parametrize("binding", [
    {"name": "EVIDENCE_WORKSPACE_SESSION", "value": "false"},
    {"name": "EVIDENCE_WORKSPACE_CLIENT_ID", "value": "existing-client"},
    {"name": "EVIDENCE_WORKSPACE_ID_EXTRA", "value": "conflicting-binding"},
    {"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "value": "credential-value"},
    {"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "secretRef": "workspace-client-secret"},
])
def test_workspace_activation_rejects_existing_session_or_credential_bindings(binding):
    before = {"properties": {
        "environmentId": "owned", "workloadProfileName": "Consumption",
        "configuration": {"secrets": []},
        "template": {"containers": [{"env": [
            {"name": "EVIDENCE_WORKSPACE_ID", "value": "fixture-workspace-guid"},
            {"name": "EVIDENCE_IQ_COSMOS_ENDPOINT", "value": "https://cosmos-target-fixture.documents.azure.com"},
            binding,
        ]}]}}}
    original = deepcopy(before)
    with pytest.raises(ValueError):
        portal.workspace_session_properties(before,
            "https://kv-target-fixture.vault.azure.net/secrets/waterguard-workspace-client/" + "a" * 32)
    assert before == original


@pytest.mark.parametrize("entries", [
    [{"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "value": "credential-value"}],
    [{"name": "EVIDENCE_WORKSPACE_CLIENT_SECRET", "secretRef": "unknown"}],
    [{"name": "EVIDENCE_WORKSPACE_SESSION", "value": "true"}],
    [{"name": "UNKNOWN", "secretRef": "workspace-client-secret"}],
    [{"name": "DUPLICATE", "value": "one"}, {"name": "DUPLICATE", "value": "two"}],
])
def test_workspace_rollout_rejects_plaintext_missing_and_foreign_credentials(entries):
    with pytest.raises(ValueError):
        portal.portal_environment(entries)


@pytest.mark.parametrize("damage", [None, "hash", "name", "version"])
def test_indexed_agent_rollout_changes_only_the_hash_bound_pin_and_protocol(damage):
    import hashlib

    manifest = json.loads((lifecycle.ROOT / "config" / "monitoring-agent.json").read_text())
    receipt = {"name": manifest["name"], "version": "5", "definitionSha256": hashlib.sha256(
        json.dumps(manifest["definition"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    runtime = {"enabled": False, "agentVersion": "4", "scheduledEnabled": False,
               "notificationsEnabled": False, "configurationVersion": 3}
    before = {"properties": {
        "environmentId": "owned", "workloadProfileName": "Consumption", "configuration": {"secrets": []},
        "template": {"scale": {"minReplicas": 1}, "containers": [{
            "image": "unchanged-tested-image", "env": [
                {"name": "EVIDENCE_MONITORING_RUNTIME", "value": json.dumps(runtime)},
                {"name": "EVIDENCE_MONITORING_FOLLOWUP", "value": "unchanged"},
            ]}]},
    }}
    original = deepcopy(before)
    if damage:
        receipt[{"hash": "definitionSha256", "name": "name", "version": "version"}[damage]] = "foreign"
        with pytest.raises(ValueError, match="exact reconciled"):
            portal.monitoring_agent_properties(before, receipt)
    else:
        snapshot, paths = portal.monitoring_agent_properties(before, receipt)
        expected = deepcopy(before["properties"])
        expected["template"]["containers"][0]["env"][0]["value"] = json.dumps({
            **runtime, "agentVersion": "5", "citationEncoding": "observation-index-v1"},
            separators=(",", ":"))
        assert snapshot == expected
        assert paths == {"properties.template.containers.0.env.0.value"}
    assert before == original


@pytest.mark.parametrize("shared_session", [False, True])
@pytest.mark.parametrize("outcome", ["ready", "delayed", "drift", "hostname-drift", "failed", "timeout"])
def test_generation_rollout_waits_for_readiness_without_redeploying(tmp_path, monkeypatch, outcome, shared_session):
    import replacement_lifecycle as recovery
    identifier = recovery.subscription_resource(
        "Microsoft.App/containerApps", "ca-swutgt-evidence", lifecycle.GROUPS[2])
    before = {"id": identifier, "identity": {"principalId": "unchanged"},
              "tags": {"managedBy": "smwtarget"},
              "properties": {"environmentId": "existing-private-environment", "workloadProfileName": "Consumption",
                  "configuration": {"ingress": {"external": False, "fqdn": "unchanged-private-host"}},
                  "template": {"containers": [{"env": [{"name": "EVIDENCE_READERS", "value": "same"},
                      {"name": "EVIDENCE_IQ_COSMOS_ENDPOINT", "value": "https://cosmos-target-fixture.documents.azure.com"}]}]}}}
    publication = {"sourceSha": "a" * 40, "image": "registry/target-runtime@sha256:" + "b" * 64}
    after = deepcopy(before)
    expected = {}
    if shared_session:
        snapshot, _ = portal.workspace_session_properties(before,
            "https://kv-target-fixture.vault.azure.net/secrets/waterguard-workspace-client/" + "a" * 32)
        expected = {"expected_template": snapshot["template"], "expected_configuration": snapshot["configuration"]}
        after["properties"].update(template=deepcopy(snapshot["template"]), configuration=deepcopy(snapshot["configuration"]))
        after["properties"]["configuration"]["ingress"]["fqdn"] = "unchanged-private-host"
    after["properties"].update(provisioningState="Succeeded", latestRevisionName="new",
                               latestReadyRevisionName="old")
    after["properties"]["template"]["containers"][0]["image"] = publication["image"]
    after["properties"]["template"]["containers"][0]["env"].append(
        {"name": "EVIDENCE_REPLACEMENT_GENERATION", "value": "r1"})
    clock, calls = [0], []
    monkeypatch.setattr(portal.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(portal.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    monkeypatch.setattr(recovery, "record", lambda *_: None)
    def get(resource, version):
        assert resource == identifier and version == "2025-07-01"
        calls.append(resource)
        result = deepcopy(after)
        if outcome == "ready" or outcome == "delayed" and len(calls) > 1:
            result["properties"]["latestReadyRevisionName"] = "new"
        elif outcome == "drift":
            result["identity"]["principalId"] = "unexpected"
        elif outcome == "hostname-drift":
            result["properties"]["configuration"]["ingress"]["fqdn"] = "unexpected-host"
        elif outcome == "failed":
            result["properties"]["provisioningState"] = "Failed"
        return result
    azure = SimpleNamespace(get=get)
    if outcome in ("ready", "delayed"):
        receipt = portal.verify_generation_rollout(azure, tmp_path, before, publication, timeout=5, **expected)
        assert receipt["revision"] == "new" and receipt["liveAcceptanceVerified"] is False
        assert len(calls) == (1 if outcome == "ready" else 2)
    else:
        with pytest.raises(RuntimeError, match={"drift": "protected binding", "hostname-drift": "protected binding", "failed": "failed provider",
                                              "timeout": "readiness timed out"}[outcome]):
            portal.verify_generation_rollout(azure, tmp_path, before, publication, timeout=5, **expected)
        assert len(calls) == (2 if outcome == "timeout" else 1)


@pytest.fixture
def target(monkeypatch, tmp_path):
    approval = {key: "fixture-approved" for key in (
        "approvalReference", "readerApprovalReference", "runtimeAccessApprovalReference",
        "consentApprovalReference", "costReviewDeferredReference")}
    approval.update(readerObjectId=READER, imageSourceSha="a" * 40, imageBuildRunId="12345",
                    archiveSha256="b" * 64, buildImageId="sha256:" + "c" * 64)
    manifest = {**lifecycle.CONFIG, "location": "westus3", "evidencePortal": approval}
    report = {"providersRegistered": {"Microsoft.App": True}, "registrationsPresent": {"api": True, "spa": True},
              "readerMfaVerified": True, "readerPremiumLicenseVerified": True,
              "foundations": {"registry": {"id": "fixture-registry-id", "name": "fixtureregistry"},
                              "workspace": {"name": "fixture-law"}}}
    control = {"buildSuccess": True, "sourceChanged": False, "changedContext": False, "failure": False, "calls": []}
    monkeypatch.setattr(lifecycle, "ROOT", tmp_path)
    monkeypatch.setattr(portal.session, "source", lambda: "d" * 40)
    monkeypatch.setattr(portal.evidence_preflight, "inspect", lambda _: report)
    def run(args):
        if args[:3] == ["gh", "run", "view"]:
            return json.dumps({"headSha": "a" * 40, "status": "completed",
                               "conclusion": "success" if control["buildSuccess"] else "failure"})
        if args[:2] == ["git", "diff"]:
            if control["changedContext"] and "seed/context.json" in args:
                return "changed packaged candidate context"
            return "changed application source" if control["sourceChanged"] else ""
        pytest.fail(f"Unexpected command {args}")
    monkeypatch.setattr(lifecycle, "run", run)
    monkeypatch.setattr(portal.verify, "private_endpoint", lambda _: None)
    monkeypatch.setattr(portal, "application_ids", lambda: {
        "smwtarget-evidence-api": API, "smwtarget-evidence-portal": SPA})
    monkeypatch.setattr(portal.vpn_access, "get", lambda _: {"id": READER})
    def deploy(name, manifest, values):
        control["calls"].append((name, values))
        if control["failure"]:
            raise RuntimeError("fixture denied scoped role condition")
        if name == "evidence-portal":
            assert values["runtimeDigest"] == "sha256:" + "e" * 64
            assert values["readerObjectId"] == READER
            return {"portalOrigin": "https://ca-swutgt-evidence.fixture.azurecontainerapps.io",
                    "portalPrivateIp": "10.60.5.4"}
        assert values["accessApproved"] is True and values["readerObjectId"] == READER
        return {"apiAppId": API, "spaAppId": SPA}
    monkeypatch.setattr(portal, "deploy_template", deploy)
    monkeypatch.setattr(portal, "verify_access", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(portal, "verify_hosting", lambda *_: None)
    local = tmp_path / ".local"
    local.mkdir()
    publication = {"privatePublicationVerified": True, "imageSourceSha": "a" * 40,
                   "archiveSha256": "b" * 64, "registryId": "fixture-registry-id",
                   "image": "fixtureregistry.azurecr.io/target-runtime@sha256:" + "e" * 64}
    (local / "evidence-image-publish.json").write_text(json.dumps(publication))
    return SimpleNamespace(manifest=manifest, report=report, control=control, publication=publication, local=local)


def test_packaged_context_change_requires_a_new_successful_image_build(target):
    target.control["changedContext"] = True
    with pytest.raises(ValueError, match="Application source differs"):
        portal.deploy(target.manifest)
    assert not target.control["calls"]


def test_approved_deployment_uses_private_digest_and_only_the_selected_reader(target):
    receipt = portal.deploy(target.manifest)
    assert [name for name, _ in target.control["calls"]] == [
        "evidence-portal", "evidence-permissions", "evidence-permissions"]
    assert [values["preauthorize"] for _, values in target.control["calls"][1:]] == [False, True]
    assert receipt["status"] == "deployed-awaiting-live-acceptance"
    assert receipt["costReviewDeferred"] is True and receipt["costWithinBudgetVerified"] is False
    assert receipt["liveAcceptanceVerified"] is False


def test_recreated_hosting_passes_the_complete_approved_reader_policy_to_iac(target):
    readers = {API: ["utility-demo-001"], "role:Target.ApproverPublisher": ["utility-demo-001"]}
    target.manifest["evidencePortal"]["evidenceReaders"] = readers
    portal.deploy(target.manifest)
    assert target.control["calls"][0][1]["evidenceReaders"] == {
        **readers, READER: ["utility-demo-001"]}


def test_reviewed_cost_path_does_not_claim_a_deferral(target, monkeypatch):
    approval = target.manifest["evidencePortal"]
    del approval["costReviewDeferredReference"]
    approval["monthlyCostPolicy"] = {"fixture": "reviewed policy"}
    checked = []
    monkeypatch.setattr(portal.session, "check_session_budget", lambda manifest, policy: checked.append(policy))
    monkeypatch.setattr(portal.evidence_preflight, "inspect", lambda manifest, policy: target.report)
    receipt = portal.deploy(target.manifest)
    assert checked and receipt["costReviewDeferred"] is False
    assert receipt["costWithinBudgetVerified"] is True and receipt["liveAcceptanceVerified"] is False


def test_reviewed_cost_path_cannot_use_a_waiver_or_missing_coverage(target):
    approval = target.manifest["evidencePortal"]
    del approval["costReviewDeferredReference"]
    approval["monthlyCostPolicy"] = {}
    with pytest.raises(ValueError):
        portal.deploy(target.manifest)
    assert not target.control["calls"]


def test_actual_monthly_review_guard_accepts_only_complete_nonwaived_estimate(target):
    approval = target.manifest["evidencePortal"]
    del approval["costReviewDeferredReference"]
    approval["monthlyCostPolicy"] = {
        "billingHours": 720, "sessions": 1, "sessionHours": 0.75, "rebuildHours": 0.25,
        "retainedMonthlyUSD": 700, "sessionHourlyUSD": 2, "rebuildHourlyUSD": 2,
        "additionalMonthlyUSD": 500, "costCoverageReviewed": True, "estimateReference": "fixture-reviewed",
    }
    target.manifest.update(budgetPeriod="Monthly", budgetAmount=1500,
                           prerequisites={key: True for key in lifecycle.APPROVALS})
    assert portal.reviewed(target.manifest) is approval
    approval["monthlyCostPolicy"]["costCoverageReviewed"] = False
    with pytest.raises(ValueError, match="Reviewed within-budget"):
        portal.reviewed(target.manifest)
    approval["monthlyCostPolicy"]["costCoverageReviewed"] = True
    target.manifest["costApproval"] = {"mode": "disposable-without-cost-ceiling"}
    with pytest.raises(ValueError, match="no disposable-cost waiver"):
        portal.reviewed(target.manifest)


def test_cost_deferral_and_reviewed_policy_cannot_be_combined(target):
    target.manifest["evidencePortal"]["monthlyCostPolicy"] = {}
    with pytest.raises(ValueError, match="cannot be combined"):
        portal.deploy(target.manifest)
    assert not target.control["calls"]


def cloud_approval(target):
    approval = target.manifest["evidencePortal"]
    del approval["costReviewDeferredReference"]
    approval["monthlyCostPolicy"] = {
        "billingHours": 720, "sessions": 1, "sessionHours": 0.75, "rebuildHours": 0.25,
        "retainedMonthlyUSD": 700, "sessionHourlyUSD": 2, "rebuildHourlyUSD": 2,
        "additionalMonthlyUSD": 500, "costCoverageReviewed": True, "estimateReference": "fixture-reviewed",
    }
    approval["cloudOnlyDeployment"] = {
        "approvalReference": "fixture-cloud-only", "keepSiteParked": True,
        "credentialChanges": False, "casePersistence": False, "perception": False,
    }
    target.manifest.update(budgetPeriod="Monthly", budgetAmount=1500,
                           prerequisites={key: True for key in lifecycle.APPROVALS})
    target.manifest["prerequisites"]["externalSecretBackupVerified"] = False
    return approval


def test_cloud_only_policy_does_not_waive_native_recovery_or_other_prerequisites(target):
    approval = cloud_approval(target)
    assert portal.reviewed(target.manifest) is approval
    with pytest.raises(ValueError, match="externalSecretBackup"):
        portal.session.check_session_budget(target.manifest, approval["monthlyCostPolicy"])
    target.manifest["prerequisites"]["vpnAppAssignmentAndMfaVerified"] = False
    with pytest.raises(ValueError, match="vpnAppAssignment"):
        portal.reviewed(target.manifest)


@pytest.mark.parametrize("field", ["keepSiteParked", "credentialChanges", "casePersistence", "perception", "liveTrial"])
def test_cloud_only_scope_expansion_is_rejected_before_mutations(target, field):
    approval = cloud_approval(target)
    if field == "liveTrial":
        target.manifest[field] = {}
    else:
        approval["cloudOnlyDeployment"][field] = not approval["cloudOnlyDeployment"][field]
    with pytest.raises(ValueError, match="cloud-only"):
        portal.reviewed(target.manifest)
    assert not target.control["calls"]


def test_cloud_only_requires_existing_access_and_actual_parked_state(target, monkeypatch):
    cloud_approval(target)
    with pytest.raises(ValueError, match="reuse existing"):
        portal.deploy(target.manifest)
    monkeypatch.setattr(portal.site_power, "inventory", lambda _: [{"id": "fixture"}])
    monkeypatch.setattr(portal.site_power, "state", lambda _: "PowerState/running")
    with pytest.raises(ValueError, match="VMs parked"):
        portal.verify_cloud_parked(target.manifest)
    monkeypatch.setattr(portal.site_power, "state", lambda _: "PowerState/deallocated")
    monkeypatch.setattr(portal.firewall_power, "firewall_state",
                        lambda: {"provisioningState": "Succeeded", "ipConfigurations": [{"id": "allocated"}]})
    with pytest.raises(ValueError, match="firewall parked"):
        portal.verify_cloud_parked(target.manifest)
    monkeypatch.setattr(portal.firewall_power, "firewall_state",
                        lambda: {"provisioningState": "Succeeded", "ipConfigurations": []})
    portal.verify_cloud_parked(target.manifest)


def test_cloud_only_rollout_keeps_backup_unverified_and_checks_final_parking(target, monkeypatch):
    cloud_approval(target)
    (target.local / "evidence-portal-deployment.json").write_text(json.dumps({
        "status": "deployed-awaiting-live-acceptance", "permissions": {"apiAppId": API},
        "ownerObjectId": READER,
    }))
    parked_checks = []
    monkeypatch.setattr(portal, "verify_cloud_parked", lambda m: parked_checks.append(m))
    monkeypatch.setattr(portal.evidence_preflight, "inspect", lambda *_: target.report)
    receipt = portal.deploy(target.manifest, reuse_existing_access=True)
    assert len(parked_checks) == 2
    assert [name for name, _ in target.control["calls"]] == ["evidence-portal"]
    assert receipt["cloudOnlyDeployment"] is True and receipt["siteParkedVerified"] is True
    assert receipt["externalSecretBackupVerified"] is False and receipt["liveAcceptanceVerified"] is False
    assert target.manifest["prerequisites"]["externalSecretBackupVerified"] is False

def test_verified_access_reuse_checks_existing_permissions_without_regrant(target, monkeypatch):
    previous = {"status": "deployed-awaiting-live-acceptance", "permissions": {"apiAppId": API},
                "ownerObjectId": READER, "hosting": {"portalOrigin": "https://fixture"}}
    (target.local / "evidence-portal-deployment.json").write_text(json.dumps(previous))
    checked = []
    monkeypatch.setattr(portal, "verify_access", lambda *args: checked.append(args[1]))
    receipt = portal.deploy(target.manifest, reuse_existing_access=True)
    assert len(checked) == 2 and [name for name, _ in target.control["calls"]] == ["evidence-portal"]
    assert receipt["ownedAccessReused"] is True and receipt["liveAcceptanceVerified"] is False


def test_access_drift_blocks_reuse_before_host_mutation(target, monkeypatch):
    (target.local / "evidence-portal-deployment.json").write_text(json.dumps({
        "status": "deployed-awaiting-live-acceptance"}))
    def deny(*args):
        raise ValueError("Existing grants differ")
    monkeypatch.setattr(portal, "verify_access", deny)
    with pytest.raises(ValueError, match="grants differ"):
        portal.deploy(target.manifest, reuse_existing_access=True)
    assert not target.control["calls"]


def test_iq_rollout_requires_actual_owned_account_and_explicit_version(target):
    target.manifest["evidencePortal"]["iqContextRead"] = {
        "accountName": "cosmos-target-fixture", "contextVersion": "1.0.0",
        "approvalReference": "fixture-read-only",
    }
    with pytest.raises(ValueError, match="actual owned"):
        portal.deploy(target.manifest)
    assert not target.control["calls"]
    target.report["foundations"]["cosmos"] = {"name": "cosmos-target-fixture"}
    portal.deploy(target.manifest)
    values = target.control["calls"][0][1]
    assert values["enableIqContextRead"] is True and values["iqContextVersion"] == "1.0.0"
    assert values["cosmosAccountName"] == "cosmos-target-fixture"


@pytest.mark.parametrize("drift", [False, True])
def test_access_recovery_verifies_existing_host_without_redeploying_it(target, monkeypatch, drift):
    hosting = {"portalOrigin": "https://ca-swutgt-evidence.fixture.azurecontainerapps.io",
               "portalPrivateIp": "10.60.5.4"}
    (target.local / "evidence-portal-deployment.json").write_text(json.dumps({
        "status": "deployment-incomplete", "hosting": hosting}))
    checked = []
    def verify_existing(_manifest, _portal, outputs, image, _foundations):
        checked.append(outputs)
        assert outputs == hosting and image == target.publication["image"]
        if drift:
            raise ValueError("Existing host differs from approved configuration")
    monkeypatch.setattr(portal, "verify_hosting", verify_existing)
    if drift:
        with pytest.raises(ValueError, match="Existing host differs"):
            portal.deploy(target.manifest, access_only=True)
        assert not target.control["calls"]
    else:
        receipt = portal.deploy(target.manifest, access_only=True)
        assert [name for name, _ in target.control["calls"]] == [
            "evidence-permissions", "evidence-permissions"]
        assert receipt["status"] == "deployed-awaiting-live-acceptance"
    assert checked == [hosting]


def test_access_recovery_requires_existing_partial_hosting_receipt(target):
    (target.local / "evidence-portal-deployment.json").write_text(json.dumps({
        "status": "deployment-incomplete"}))
    with pytest.raises(ValueError, match="hosting outputs required"):
        portal.deploy(target.manifest, access_only=True)
    assert not target.control["calls"]


@pytest.mark.parametrize("failure", ["reader", "provider", "build", "source", "approval"])
def test_missing_prerequisite_never_deploys_or_grants(target, failure):
    if failure == "reader":
        target.report["readerMfaVerified"] = False
    elif failure == "provider":
        target.report["providersRegistered"]["Microsoft.App"] = False
    elif failure == "build":
        target.control["buildSuccess"] = False
    elif failure == "source":
        target.control["sourceChanged"] = True
    else:
        del target.manifest["evidencePortal"]["costReviewDeferredReference"]
    with pytest.raises(ValueError):
        portal.deploy(target.manifest)
    assert not target.control["calls"]


def test_foreign_or_unverified_published_digest_is_refused(target):
    target.publication["registryId"] = "foreign"
    (target.local / "evidence-image-publish.json").write_text(json.dumps(target.publication))
    with pytest.raises(ValueError, match="publication receipt"):
        portal.deploy(target.manifest)
    assert not target.control["calls"]


def test_azure_access_failure_is_recorded_without_a_broader_role_fallback(target):
    target.control["failure"] = True
    with pytest.raises(RuntimeError, match="denied scoped role"):
        portal.deploy(target.manifest)
    receipt = json.loads((target.local / "evidence-portal-deployment.json").read_text())
    assert receipt["status"] == "deployment-incomplete"
    assert len(target.control["calls"]) == 1


def test_failed_scope_readback_never_submits_preauthorization(target, monkeypatch):
    def fail_scope(_portal, _receipt, *, preauthorization_required):
        assert preauthorization_required is False
        raise ValueError("Created scope readback differs from the admitted permission")
    monkeypatch.setattr(portal, "verify_access", fail_scope)
    with pytest.raises(ValueError, match="scope readback differs"):
        portal.deploy(target.manifest)
    assert len(target.control["calls"]) == 2
    assert target.control["calls"][1][1]["preauthorize"] is False
    receipt = json.loads((target.local / "evidence-portal-deployment.json").read_text())
    assert receipt["status"] == "deployment-incomplete" and receipt["liveAcceptanceVerified"] is False


@pytest.mark.parametrize("drift", [None, "scope", "redirect", "reader", "credential", "preauthorization"])
@pytest.mark.parametrize("preauthorization_required", [False, True])
def test_owned_api_readback_rejects_extra_access_or_wrong_origin(monkeypatch, drift, preauthorization_required):
    origin = "https://ca-swutgt-evidence.fixture.azurecontainerapps.io"
    scope, role = "fixture-scope", "fixture-role"
    permissions = {"apiAppId": API, "spaAppId": SPA, "apiPrincipalId": "api-principal",
                   "spaPrincipalId": "spa-principal", "scopeId": scope, "roleId": role}
    apps = {
        API: {"id": "api-object", "uniqueName": "smwtarget-evidence-api", "signInAudience": "AzureADMyOrg",
              "identifierUris": ["api://" + API], "api": {"requestedAccessTokenVersion": 2,
                  "oauth2PermissionScopes": [{"id": scope, "value": "Evidence.Read", "type": "Admin", "isEnabled": True}],
                  "preAuthorizedApplications": [{"appId": SPA, "delegatedPermissionIds": [scope]}]},
              "appRoles": [{"id": role, "value": "Evidence.Reader", "allowedMemberTypes": ["User"], "isEnabled": True}]},
        SPA: {"id": "spa-object", "uniqueName": "smwtarget-evidence-portal", "signInAudience": "AzureADMyOrg",
              "spa": {"redirectUris": [origin + "/"]},
              "requiredResourceAccess": [{"resourceAppId": API, "resourceAccess": [{"id": scope, "type": "Scope"}]}]},
    }
    if drift == "scope":
        apps[API]["api"]["oauth2PermissionScopes"].append({"value": "extra"})
    elif drift == "redirect":
        apps[SPA]["spa"]["redirectUris"] = ["https://public.invalid/"]
    elif drift == "credential":
        apps[API]["passwordCredentials"] = [{"keyId": "unexpected"}]
    elif drift == "preauthorization":
        apps[API]["api"]["preAuthorizedApplications"] = []
    def collection(path):
        if path.startswith("/applications?$filter="):
            return [apps[path.split("'")[1]]]
        if path.endswith("/owners"):
            return [{"id": READER}]
        principal = path.split("/")[2]
        grants = [{"principalId": READER, "resourceId": principal, "principalType": "User",
                   "appRoleId": role if principal == "api-principal" else "00000000-0000-0000-0000-000000000000"}]
        return grants + ([{"principalId": "unexpected"}] if drift == "reader" else [])
    monkeypatch.setattr(portal.vpn_access, "collection", collection)
    monkeypatch.setattr(portal.vpn_access, "get", lambda path: {
        "appId": API if path.endswith("api-principal") else SPA,
        "appRoleAssignmentRequired": True, "accountEnabled": True})
    receipt = {"permissions": permissions, "hosting": {"portalOrigin": origin}, "ownerObjectId": READER}
    if drift and not (drift == "preauthorization" and not preauthorization_required):
        with pytest.raises(ValueError):
            VERIFY_ACCESS({"readerObjectId": READER}, receipt, preauthorization_required=preauthorization_required)
    else:
        VERIFY_ACCESS({"readerObjectId": READER}, receipt, preauthorization_required=preauthorization_required)


@pytest.mark.parametrize("private", [True, False])
def test_publication_requires_private_endpoints_and_keeps_docker_auth_isolated(target, monkeypatch, private):
    monkeypatch.setattr(portal, "archive_config_id", lambda *_: "sha256:" + "c" * 64)
    monkeypatch.setattr(portal.subprocess, "run", lambda *_args, **_kwargs: None)
    fixture_run = lifecycle.run
    def run(args):
        if args[0] != "docker":
            return fixture_run(args)
        return "npipe:////./pipe/dockerDesktopLinuxEngine" if "context" in args else "sha256:" + "c" * 64
    monkeypatch.setattr(lifecycle, "run", run)
    monkeypatch.setattr(lifecycle, "az", lambda *_: {
        "publicNetworkAccess": "Disabled", "dataEndpointEnabled": True,
        "dataEndpointHostNames": ["fixtureregistry.westus3.data.azurecr.io"]})
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setenv("DOCKER_CONFIG", "original-shared-config")
    checked, published, auth_paths = [], [], []
    def endpoint(url):
        checked.append(url)
        if not private:
            raise RuntimeError("registry resolves publicly")
    def push(registry, source_sha, *, tag_prefix):
        assert os.environ["DOCKER_CONFIG"] != "original-shared-config"
        assert os.environ["DOCKER_HOST"].startswith("npipe:")
        assert tag_prefix == "evidence"
        auth_paths.append(Path(os.environ["DOCKER_CONFIG"]))
        assert auth_paths[-1].is_dir()
        published.append(registry)
        return registry + "/target-runtime@sha256:" + "e" * 64
    monkeypatch.setattr(portal.verify, "private_endpoint", endpoint)
    monkeypatch.setattr(portal.images, "publish_hmi_runtime", push)
    if private:
        receipt = portal.publish(target.manifest, target.local / "fixture.tar")
        assert receipt["privatePublicationVerified"] is True
        assert len(checked) == 2 and published == ["fixtureregistry.azurecr.io"]
        assert all(not path.exists() for path in auth_paths)
    else:
        with pytest.raises(RuntimeError, match="resolves publicly"):
            portal.publish(target.manifest, target.local / "fixture.tar")
        assert not published
    assert os.environ["DOCKER_CONFIG"] == "original-shared-config" and "DOCKER_HOST" not in os.environ


@pytest.mark.parametrize("drift", [
    None, "cpu", "identity", "audience", "public", "role", "iq",
    "iq-scope", "iq-extra", "iq-write", "iq-endpoint", "iq-public", "iq-unadmitted", "iq-duplicate",
])
def test_hosting_readback_rejects_capacity_identity_audience_or_access_drift(target, monkeypatch, drift):
    prefix = f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[2]}/providers/"
    pull_id = prefix + "Microsoft.ManagedIdentity/userAssignedIdentities/id-evidence-pull"
    env_id = prefix + "Microsoft.App/managedEnvironments/cae-swutgt-evidence"
    subnet_id = prefix + "Microsoft.Network/virtualNetworks/vnet-cloud/subnets/snet-evidence"
    origin = "https://ca-swutgt-evidence.fixture.azurecontainerapps.io"
    image = target.publication["image"]
    foundations = target.report["foundations"]
    foundations["workspace"]["id"] = "fixture-workspace-id"
    outputs = {"queryPrincipalId": "query", "pullPrincipalId": "pull", "portalOrigin": origin,
               "portalPrivateIp": "10.60.5.4", "evidenceSubnetNsgId": "fixture-nsg",
               "evidenceSubnetRouteId": "fixture-routes", "queryAssignmentId": "query-assignment",
               "pullAssignmentId": "pull-assignment"}
    variables = {"EVIDENCE_READERS": json.dumps({READER: ["utility-demo-001"]}, separators=(",", ":")),
                 "EVIDENCE_HOSTING_MODE": "container-apps", "EVIDENCE_PORTAL_ORIGIN": origin,
                 "EVIDENCE_API_AUDIENCE": API, "EVIDENCE_SPA_CLIENT_ID": SPA,
                 "EVIDENCE_WORKSPACE_ID": "fixture-workspace-guid"}
    container = {"image": image, "command": ["python", "-m", "target.evidence_server"],
                 "resources": {"cpu": 0.25, "memory": "0.5Gi"},
                 "env": [{"name": key, "value": value} for key, value in variables.items()]}
    app = {"identity": {"principalId": "query", "userAssignedIdentities": {pull_id: {}}},
           "properties": {"environmentId": env_id,
               "configuration": {"ingress": {"allowInsecure": False, "external": True,
                   "ipSecurityRestrictions": [{"action": "Allow", "ipAddressRange": "10.250.0.0/24"}]},
                   "registries": [{"server": "fixtureregistry.azurecr.io", "identity": pull_id}]},
               "template": {"containers": [container], "scale": {"minReplicas": 0, "maxReplicas": 1}}}}
    env = {"properties": {"publicNetworkAccess": "Disabled", "staticIp": "10.60.5.4",
                          "vnetConfiguration": {"internal": True, "infrastructureSubnetId": subnet_id}}}
    grants = [{"principalId": "query", "id": "query-assignment", "scope": "fixture-workspace-id",
               "conditionVersion": "2.0", "condition": "fixture-condition", "roleDefinitionId": "fixture-role"},
              {"principalId": "pull", "id": "pull-assignment", "scope": "fixture-registry-id",
               "roleDefinitionId": "/roles/7f951dda-4ed3-4680-a7ca-43fe172d538d"}]
    resources = {
        prefix + "Microsoft.App/containerApps/ca-swutgt-evidence": app,
        env_id: env, "fixture-workspace-id": {"properties": {"customerId": "fixture-workspace-guid"}},
        subnet_id: {"properties": {"networkSecurityGroup": {"id": "fixture-nsg"},
                                  "routeTable": {"id": "fixture-routes"}}},
        "fixture-routes": {"properties": {"routes": [{"properties": {
            "addressPrefix": "10.50.0.0/16", "nextHopType": "None"}}]}},
        "fixture-nsg": {"properties": {"securityRules": [{"name": "deny-plant-network", "properties": {
            "priority": 100, "access": "Deny", "direction": "Outbound", "destinationAddressPrefix": "10.50.0.0/16"}}]}},
        "fixture-role": {"properties": {"permissions": [{
            "actions": ["Microsoft.OperationalInsights/workspaces/query/read"], "notActions": [],
            "dataActions": ["Microsoft.OperationalInsights/workspaces/tables/data/read"], "notDataActions": []}]}},
    }
    iq_grants = []
    if drift and drift.startswith("iq"):
        account_id = (f"/subscriptions/{lifecycle.SUBSCRIPTION}/resourceGroups/{lifecycle.GROUPS[1]}"
                      "/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-target-fixture")
        endpoint = "https://cosmos-target-fixture.documents.azure.com:443/"
        outputs.update(iqContextAssignmentId="iq-assignment", iqContextDefinitionId="iq-definition")
        foundations["cosmos"] = {"id": account_id, "name": "cosmos-target-fixture"}
        target.manifest["evidencePortal"]["iqContextRead"] = {
            "accountName": "cosmos-target-fixture", "contextVersion": "1.0.0",
            "approvalReference": "fixture-read-only",
        }
        container["env"].extend([
            {"name": "EVIDENCE_IQ_COSMOS_ENDPOINT", "value": endpoint},
            {"name": "EVIDENCE_IQ_CONTEXT_VERSION", "value": "1.0.0"},
        ])
        resources[account_id] = {"id": account_id, "name": "cosmos-target-fixture", "properties": {
            "publicNetworkAccess": "Disabled", "disableLocalAuth": True, "documentEndpoint": endpoint,
        }}
        resources["iq-definition"] = {"properties": {
            "assignableScopes": [account_id], "type": "CustomRole",
            "permissions": [{"dataActions": [
                "Microsoft.DocumentDB/databaseAccounts/readMetadata",
                "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read",
            ]}],
        }}
        iq_grants = [{"id": "iq-assignment", "principalId": "query",
                      "scope": account_id + "/dbs/target/colls/context", "roleDefinitionId": "iq-definition"}]
        if drift == "iq-scope":
            iq_grants[0]["scope"] = account_id
        elif drift == "iq-extra":
            iq_grants.append({**iq_grants[0], "id": "extra"})
        elif drift == "iq-write":
            resources["iq-definition"]["properties"]["permissions"][0]["dataActions"].append(
                "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create")
        elif drift == "iq-endpoint":
            container["env"][-2]["value"] = "https://foreign.documents.azure.com/"
        elif drift == "iq-public":
            resources[account_id]["properties"]["publicNetworkAccess"] = "Enabled"
        elif drift == "iq-unadmitted":
            del target.manifest["evidencePortal"]["iqContextRead"]
        elif drift == "iq-duplicate":
            container["env"].append({"name": "EVIDENCE_IQ_COSMOS_ENDPOINT", "value": endpoint})
    if drift == "cpu":
        container["resources"]["cpu"] = 1
    elif drift == "identity":
        app["identity"]["userAssignedIdentities"]["unexpected-identity"] = {}
    elif drift == "audience":
        container["env"].append({"name": "EVIDENCE_API_AUDIENCE", "value": "foreign-api"})
    elif drift == "public":
        env["properties"]["publicNetworkAccess"] = "Enabled"
    elif drift == "role":
        grants[0]["condition"] = "unbounded"
    monkeypatch.setattr(portal, "query_condition", lambda: "fixture-condition")
    def az(*args):
        if args[0] == "role":
            return grants
        if args[:5] == ("cosmosdb", "sql", "role", "assignment", "list"):
            return iq_grants
        return resources[args[3]]
    monkeypatch.setattr(lifecycle, "az", az)
    if drift not in (None, "iq"):
        with pytest.raises(ValueError):
            VERIFY_HOSTING(target.manifest, target.manifest["evidencePortal"], outputs, image, foundations)
    else:
        VERIFY_HOSTING(target.manifest, target.manifest["evidencePortal"], outputs, image, foundations)
