targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false
@allowed(['westus3'])
param location string
@allowed(['r1', 'r2', 'r3'])
param replacementGeneration string
@description('Existing reviewed app settings, independently read before preview; no grants or identity replacement.')
param settings object
@minLength(71)
@maxLength(71)
param runtimeDigest string
@description('Opt-in inactive configuration drafts; empty preserves the original read-only app.')
param configurationEditors object = {}
@description('Explicit configuration review/version publication opt-in; no runtime activation.')
param enableConfigurationPublishing bool = false
param enableMonitoringContext bool = false
param enableWorkspaceSession bool = false
param workspaceSessionClientSecretUri string = ''
param monitoringContextReviews object = {}
param monitoringKnowledge object = {}
param nativeSecurity object = {}
param procedureLibrary object = {}
param responseCoordinator object = {}
param monitoringRuntime object = {}
param monitoringFollowup object = {}
param syntheticData object = {}
param syntheticExecution object = {}
param utilitySync object = {}
@description('Independently read existing portal system identity. Required for synthetic opt-in so what-if can resolve the exact DCR-scoped assignment before mutation.')
param syntheticPrincipalId string = ''
param cyberReviewAssignments object = {}
param cyberImpactRuntime object = {}
@description('Independently read app snapshot; the lifecycle enforces an exact image-only or explicitly approved Monitoring/lab-binding diff.')
param retainedAppProperties object = {}

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[2] : fail('Explicit rollout approval and exact target context required.')
}
module app 'evidence-app.bicep' = {
  name: 'evidence-adopted-app'
  scope: platform
  params: {
    location: location
    tags: settings.tags
    environmentName: settings.environmentName
    pullIdentityId: settings.pullIdentityId
    apiAppId: settings.apiAppId
    spaAppId: settings.spaAppId
    readerObjectId: settings.readerObjectId
    evidenceReaders: settings.?evidenceReaders ?? {}
    workspaceGuid: settings.workspaceGuid
    runtimeDigest: runtimeDigest
    registryName: settings.registryName
    iqCosmosEndpoint: settings.iqCosmosEndpoint
    iqContextVersion: settings.iqContextVersion
    replacementGeneration: replacementGeneration
    retainedAppProperties: retainedAppProperties
    configurationEditors: configurationEditors
    enableConfigurationPublishing: enableConfigurationPublishing
    enableMonitoringContext: enableMonitoringContext
    enableWorkspaceSession: enableWorkspaceSession
    workspaceSessionClientSecretUri: workspaceSessionClientSecretUri
    monitoringContextReviews: monitoringContextReviews
    monitoringKnowledge: monitoringKnowledge
    nativeSecurity: nativeSecurity
    procedureLibrary: procedureLibrary
    responseCoordinator: responseCoordinator
    monitoringRuntime: monitoringRuntime
    monitoringFollowup: monitoringFollowup
    syntheticData: syntheticData
    syntheticExecution: syntheticExecution
    utilitySync: utilitySync
    cyberReviewAssignments: cyberReviewAssignments
    cyberImpactRuntime: cyberImpactRuntime
  }
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: target.resourceGroups[1]
}
module syntheticAccess 'evidence-synthetic-access.bicep' = if (!empty(syntheticData)) {
  name: 'evidence-synthetic-access'
  scope: data
  params: {
    principalId: empty(syntheticPrincipalId) ? fail('Explicit existing portal system principal required for synthetic ingestion.') : syntheticPrincipalId
  }
}
output queryPrincipalId string = app.outputs.queryPrincipalId
output portalOrigin string = app.outputs.origin
