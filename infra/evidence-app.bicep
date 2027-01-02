@allowed(['westus3'])
param location string
param tags object
param environmentName string
param pullIdentityId string
@minLength(36)
@maxLength(36)
param apiAppId string
@minLength(36)
@maxLength(36)
param spaAppId string
@minLength(36)
@maxLength(36)
param readerObjectId string
@description('Additional exact evidence principals scoped only to the two admitted utilities; publisher-role and user object bindings only. Existing explicit reader access remains.')
param evidenceReaders object = {}
param workspaceGuid string
@minLength(71)
@maxLength(71)
param runtimeDigest string
param registryName string
param iqCosmosEndpoint string = ''
param iqContextVersion string = ''
@description('Separately approved confidential Web client, private session container and secret-read grant must already exist. Never grants Entra permissions.')
param enableWorkspaceSession bool = false
@description('Version-pinned Key Vault URI only; never a secret value. Staged activation requires an existing managed application identity.')
param workspaceSessionClientSecretUri string = ''
@description('Explicit per-actor utility grants; empty disables administration. Review/publish grants require publication opt-in.')
param configurationEditors object = {}
@description('Enable reviewed configuration versions only, never monitoring or notification activation.')
param enableConfigurationPublishing bool = false
@description('Read-only monitoring-context endpoint; never starts evaluations or monitoring.')
param enableMonitoringContext bool = false
@description('Independently reviewed context hash/reviewer/reference pins, keyed by utility and edition. Empty leaves mappings unreviewed.')
param monitoringContextReviews object = {}
@description('Optional private Blob endpoint and exact approved utility/document/version pins. Requires separately approved scoped read role.')
param monitoringKnowledge object = {}
@description('Opt-in native Sentinel workspace/rule allowlist and Defender for Cloud reads. Separate scoped ARM read grants are required; never enables workers, licensing or XDR.')
param nativeSecurity object = {}
@description('Opt-in private Blob procedure library endpoint. Requires separate scoped publication access and explicit procedure permissions; never activates workers.')
param procedureLibrary object = {}
@description('Opt-in human coordination and separately gated pinned advisory agent. Requires explicit investigation/model authority and private workflow access; no email or equipment action.')
param responseCoordinator object = {}
@description('Explicit worker configuration: enabled starts/stops scheduling, pollSeconds controls wake-ups (5-60, default 15), notificationsEnabled separately opts into email (default false). Activation requires a reviewed version, pinned agent and always-on replica. See config/monitoring-worker.example.json.')
param monitoringRuntime object = {}
@description('Opt-in bounded manual continuation of one existing Monitoring case. No scheduler; assessment-ready notification follows saved findings, with human review separate.')
param monitoringFollowup object = {}
@description('Opt-in bounded lab ingestion for Setup and same-page simulation controls. Requires existing private DCE/DCR, published version, scoped DCR identity grant and explicit test-generate utility assignment; view grants permit saved-result reads only. Same-page controls use the separately enabled shared workspace session. Never activates Monitoring, notifications or Sentinel.')
param syntheticData object = {}
@description('Separate default-off exact-run full-accelerator capability on existing resources. Requires scoped ingestion, reviewed Monitoring/history/procedures, four immutable same-utility model versions, independent administrator authority and exact approved recipient. Does not enable global jobs, substitute the original recovery case or automate human review.')
param syntheticExecution object = {}
@description('Separately reviewed Utility-Sync published-version/runtime/ingestion/fresh-advisory binding on existing resources. Empty is disabled. Never initializes or approves context, grants query access, imports demo history, or enables the demo worker.')
param utilitySync object = {}
@description('Explicit per-actor utility cyber view/submit/review grants. Empty disables the manual native-export review API; no agent or notification activation.')
param cyberReviewAssignments object = {}
@description('Separate historical cyber-impact runtime. Empty is disabled; notification enablement and reviewed source prerequisites remain independent.')
param cyberImpactRuntime object = {}
@allowed(['', 'r1', 'r2', 'r3'])
param replacementGeneration string = ''
@description('Reviewed rollout snapshot of an existing owned app; empty uses the declarative initial configuration.')
param retainedAppProperties object = {}

var validDigest = startsWith(runtimeDigest, 'sha256:') && length(filter(range(7, 64), i => !contains('0123456789abcdef', substring(runtimeDigest, i, 1)))) == 0
var image = validDigest ? '${registryName}.azurecr.io/target-runtime@${runtimeDigest}' : fail('A validated immutable sha256 image digest is required.')
var appName = 'ca-swutgt-evidence'
resource environment 'Microsoft.App/managedEnvironments@2025-07-01' existing = {
  name: environmentName
}
var portalOrigin = 'https://${appName}.${environment.properties.defaultDomain}'
var workspaceSecret = enableWorkspaceSession ? (startsWith(workspaceSessionClientSecretUri, 'https://') && contains(workspaceSessionClientSecretUri, '${az.environment().suffixes.keyvaultDns}/secrets/waterguard-workspace-client/') && length(last(split(workspaceSessionClientSecretUri, '/'))) == 32 && !empty(iqCosmosEndpoint) ? workspaceSessionClientSecretUri : fail('Private session foundation and version-pinned workspace credential reference required.')) : ''
resource app 'Microsoft.App/containerApps@2025-07-01' = {
  name: appName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned, UserAssigned'
    userAssignedIdentities: { '${pullIdentityId}': {} }
  }
  properties: !empty(retainedAppProperties) ? union(retainedAppProperties, {
    template: union(retainedAppProperties.template, {
      containers: [union(retainedAppProperties.template.containers[0], { image: image })]
    })
  }) : {
    environmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
        ipSecurityRestrictions: [{
          name: 'operator-vpn'
          action: 'Allow'
          ipAddressRange: '10.250.0.0/24'
          description: 'Private operator VPN only; JWT reader authorization is independently required.'
        }]
      }
      registries: [{ server: '${registryName}.azurecr.io', identity: pullIdentityId }]
      secrets: enableWorkspaceSession ? [{
        name: 'workspace-client-secret'
        keyVaultUrl: workspaceSecret
        identity: 'system'
      }] : []
    }
    template: {
      containers: [{
        name: 'evidence'
        image: image
        command: ['python', '-m', 'target.evidence_server']
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
        env: concat([
          { name: 'EVIDENCE_HOSTING_MODE', value: 'container-apps' }
          { name: 'EVIDENCE_API_AUDIENCE', value: apiAppId }
          { name: 'EVIDENCE_SPA_CLIENT_ID', value: spaAppId }
          { name: 'EVIDENCE_WORKSPACE_ID', value: workspaceGuid }
          { name: 'EVIDENCE_PORTAL_ORIGIN', value: portalOrigin }
          { name: 'EVIDENCE_READERS', value: string(union(evidenceReaders, { '${readerObjectId}': ['utility-demo-001'] })) }
          { name: 'EVIDENCE_IQ_COSMOS_ENDPOINT', value: iqCosmosEndpoint }
          { name: 'EVIDENCE_IQ_CONTEXT_VERSION', value: iqContextVersion }
          { name: 'EVIDENCE_REPLACEMENT_GENERATION', value: replacementGeneration }
        ], enableWorkspaceSession ? [
          { name: 'EVIDENCE_WORKSPACE_SESSION', value: 'true' }
          { name: 'EVIDENCE_WORKSPACE_CLIENT_SECRET', secretRef: 'workspace-client-secret' }
        ] : [], empty(configurationEditors) ? [] : [
          { name: 'EVIDENCE_CONFIGURATION_EDITORS', value: string(configurationEditors) }
        ], enableConfigurationPublishing ? [
          { name: 'EVIDENCE_CONFIGURATION_PUBLISHING', value: empty(configurationEditors) ? fail('Publication requires explicit utility assignments.') : 'true' }
        ] : [], enableMonitoringContext ? [
          { name: 'EVIDENCE_MONITORING_CONTEXT_ENABLED', value: enableConfigurationPublishing ? 'true' : fail('Monitoring context requires publication support.') }
        ] : [], empty(monitoringContextReviews) ? [] : [
          { name: 'EVIDENCE_MONITORING_CONTEXT_REVIEWS', value: enableMonitoringContext ? string(monitoringContextReviews) : fail('Context review pins require the read-only context endpoint.') }
        ], empty(monitoringKnowledge) ? [] : [
          { name: 'EVIDENCE_MONITORING_KNOWLEDGE', value: enableMonitoringContext ? string(monitoringKnowledge) : fail('Knowledge reads require the read-only context endpoint.') }
        ], empty(nativeSecurity) ? [] : [
          { name: 'EVIDENCE_NATIVE_SECURITY', value: enableMonitoringContext ? string(nativeSecurity) : fail('Native security requires the reviewed IQ reader.') }
        ], empty(responseCoordinator) ? [] : [
          { name: 'EVIDENCE_RESPONSE_COORDINATOR', value: enableMonitoringContext && !empty(cyberReviewAssignments) ? string(responseCoordinator) : fail('Coordinator requires reviewed context and explicit investigation authority.') }
        ], empty(procedureLibrary) ? [] : [
          { name: 'EVIDENCE_PROCEDURE_LIBRARY', value: enableMonitoringContext && enableConfigurationPublishing && !empty(configurationEditors) ? string(procedureLibrary) : fail('Procedure management requires reviewed cloud configuration and explicit authority.') }
        ], empty(monitoringRuntime) ? [] : [
          { name: 'EVIDENCE_MONITORING_RUNTIME', value: enableMonitoringContext ? string(monitoringRuntime) : fail('Monitoring runtime requires the scoped IQ reader.') }
        ], empty(monitoringFollowup) ? [] : [
          { name: 'EVIDENCE_MONITORING_FOLLOWUP', value: enableMonitoringContext && enableConfigurationPublishing && !empty(configurationEditors) ? string(monitoringFollowup) : fail('Monitoring follow-up requires reviewed context and explicit administration grants.') }
        ], empty(syntheticData) ? [] : [
          { name: 'EVIDENCE_SYNTHETIC_DATA', value: enableConfigurationPublishing && !empty(configurationEditors) ? string(syntheticData) : fail('Synthetic generation requires explicit lab administration and published configuration.') }
        ], empty(syntheticExecution) ? [] : [
          { name: 'EVIDENCE_SYNTHETIC_EXECUTION', value: enableWorkspaceSession && enableMonitoringContext && enableConfigurationPublishing && !empty(configurationEditors) && !empty(syntheticData) && !empty(monitoringRuntime) ? string(syntheticExecution) : fail('Targeted execution requires shared sessions, reviewed runtime and existing scoped ingestion; activation must be separately approved.') }
        ], empty(utilitySync) ? [] : [
          { name: 'EVIDENCE_UTILITY_SYNC', value: enableWorkspaceSession && enableMonitoringContext && enableConfigurationPublishing && !empty(syntheticData) && !empty(monitoringRuntime) && !empty(monitoringFollowup) ? string(utilitySync) : fail('Utility-Sync requires existing shared sessions, reviewed publication, scoped readers and the existing model/ingestion bindings.') }
        ], empty(cyberReviewAssignments) ? [] : [
          { name: 'EVIDENCE_CYBER_REVIEW_ASSIGNMENTS', value: enableMonitoringContext ? string(cyberReviewAssignments) : fail('Cyber review requires the published and reviewed monitoring-context reader.') }
        ], empty(cyberImpactRuntime) ? [] : [
          { name: 'EVIDENCE_CYBER_IMPACT_RUNTIME', value: enableMonitoringContext && !empty(cyberReviewAssignments) ? string(cyberImpactRuntime) : fail('Cyber impact requires the published-context reader and explicit independent review grants.') }
        ])
        probes: [
          { type: 'Startup', tcpSocket: { port: 8080 }, initialDelaySeconds: 5, periodSeconds: 5, failureThreshold: 24 }
          { type: 'Readiness', tcpSocket: { port: 8080 }, periodSeconds: 10, failureThreshold: 3 }
          { type: 'Liveness', tcpSocket: { port: 8080 }, periodSeconds: 30, failureThreshold: 3 }
        ]
      }]
      scale: {
        minReplicas: ((empty(monitoringRuntime) ? false : monitoringRuntime.enabled) || (empty(cyberImpactRuntime) ? false : cyberImpactRuntime.enabled) || (empty(utilitySync) ? false : utilitySync.monitoring.enabled)) ? 1 : 0
        maxReplicas: 1
        rules: [{ name: 'bounded-http', http: { metadata: { concurrentRequests: '4' } } }]
      }
    }
  }
}
output origin string = portalOrigin
output queryPrincipalId string = app.identity.principalId!
