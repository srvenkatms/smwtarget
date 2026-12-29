targetScope = 'subscription'

@allowed(['westus3'])
param location string
@minLength(1)
param approvalReference string
@description('Default fails closed. Budget, source admission, MFA and administrator checks are external prerequisites, not established by this flag.')
param deployPortal bool = false
param apiAppId string
param spaAppId string
param readerObjectId string
@description('Approved additional demo-utility evidence readers; preserved explicit-user grants and publisher-role binding only.')
param evidenceReaders object = {}
@minLength(71)
@maxLength(71)
param runtimeDigest string
@minLength(4)
@maxLength(63)
param workspaceName string
@minLength(5)
@maxLength(50)
param registryName string
param enableIqContextRead bool = false
param enableWorkspaceSession bool = false
param workspaceSessionClientSecretUri string = ''
param nativeSecurityEgressApproved bool = false
param iqReadApprovalReference string = ''
param cosmosAccountName string = ''
@allowed(['1.0.0'])
param iqContextVersion string = '1.0.0'

var target = loadJsonContent('../config/environment.json')
var approvedScope = deployPortal && tenant().tenantId == target.tenantId && subscription().subscriptionId == target.subscriptionId
var tags = {
  managedBy: 'smwtarget'
  environment: 'swutgt-phase1'
  component: 'evidence-portal'
  approval: approvalReference
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approvedScope ? target.resourceGroups[2] : fail('Portal deployment is not authorized in this tenant/subscription.')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approvedScope ? target.resourceGroups[1] : fail('Portal deployment is not authorized in this tenant/subscription.')
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
  scope: data
}
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: cosmosAccountName
  scope: data
}

module environment 'evidence-environment.bicep' = {
  name: 'evidence-private-environment'
  scope: platform
  params: {
    location: location
    tags: tags
    workspaceId: workspace.id
    nativeSecurityEgressApproved: nativeSecurityEgressApproved
  }
}
module pull 'evidence-pull.bicep' = {
  name: 'evidence-image-pull'
  scope: data
  params: { principalId: environment.outputs.pullPrincipalId, registryName: registryName }
}
module privateDns 'evidence-dns.bicep' = {
  name: 'evidence-private-dns'
  scope: platform
  params: {
    domain: environment.outputs.defaultDomain
    staticIp: environment.outputs.staticIp
    tags: tags
  }
}
module app 'evidence-app.bicep' = {
  name: 'evidence-private-app'
  scope: platform
  params: {
    location: location
    tags: tags
    environmentName: environment.outputs.environmentName
    pullIdentityId: environment.outputs.pullIdentityId
    apiAppId: apiAppId
    spaAppId: spaAppId
    readerObjectId: readerObjectId
    evidenceReaders: evidenceReaders
    workspaceGuid: workspace.properties.customerId
    runtimeDigest: runtimeDigest
    registryName: registryName
    iqCosmosEndpoint: enableIqContextRead ? cosmos.properties.documentEndpoint : ''
    iqContextVersion: enableIqContextRead ? iqContextVersion : ''
    enableWorkspaceSession: enableWorkspaceSession
    workspaceSessionClientSecretUri: workspaceSessionClientSecretUri
  }
  dependsOn: [pull, privateDns]
}
module query 'evidence-read-access.bicep' = {
  name: 'evidence-bounded-read'
  scope: data
  params: { principalId: app.outputs.queryPrincipalId, workspaceName: workspaceName }
}
module contextRead 'evidence-context-read.bicep' = if (enableIqContextRead) {
  name: 'evidence-context-point-read'
  scope: data
  params: {
    accountName: !empty(trim(iqReadApprovalReference)) && startsWith(cosmosAccountName, 'cosmos-target-') ? cosmosAccountName : fail('Explicit IQ context read approval and owned Cosmos account required.')
    principalId: app.outputs.queryPrincipalId
  }
}

output portalOrigin string = app.outputs.origin
output portalPrivateIp string = environment.outputs.staticIp
output queryPrincipalId string = app.outputs.queryPrincipalId
output pullPrincipalId string = environment.outputs.pullPrincipalId
output managedInfrastructureGroup string = environment.outputs.managedInfrastructureGroup
output evidenceSubnetNsgId string = environment.outputs.nsgId
output evidenceSubnetRouteId string = environment.outputs.routeId
output queryAssignmentId string = query.outputs.assignmentId
output pullAssignmentId string = pull.outputs.assignmentId
output iqContextAssignmentId string = enableIqContextRead ? contextRead!.outputs.assignmentId : ''
output iqContextDefinitionId string = enableIqContextRead ? contextRead!.outputs.definitionId : ''
