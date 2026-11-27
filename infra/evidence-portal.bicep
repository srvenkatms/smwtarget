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
@minLength(71)
@maxLength(71)
param runtimeDigest string

var approvedScope = deployPortal && tenant().tenantId == 'bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf' && subscription().subscriptionId == 'cdc3a3af-3639-47eb-89d6-31497f8b169f'
var tags = {
  managedBy: 'smwtarget'
  environment: 'swutgt-phase1'
  component: 'evidence-portal'
  approval: approvalReference
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approvedScope ? 'rg-swutgt-platform' : fail('Portal deployment is not authorized in this tenant/subscription.')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approvedScope ? 'rg-swutgt-u001-data' : fail('Portal deployment is not authorized in this tenant/subscription.')
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: 'law-target-full-d1fe7993eaa1c'
  scope: data
}

module environment 'evidence-environment.bicep' = {
  name: 'evidence-private-environment'
  scope: platform
  params: {
    location: location
    tags: tags
    workspaceId: workspace.id
  }
}
module pull 'evidence-pull.bicep' = {
  name: 'evidence-image-pull'
  scope: data
  params: { principalId: environment.outputs.pullPrincipalId }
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
    workspaceGuid: workspace.properties.customerId
    runtimeDigest: runtimeDigest
  }
  dependsOn: [pull, privateDns]
}
module query 'evidence-read-access.bicep' = {
  name: 'evidence-bounded-read'
  scope: data
  params: { principalId: app.outputs.queryPrincipalId }
}

output portalOrigin string = app.outputs.origin
output managedInfrastructureGroup string = environment.outputs.managedInfrastructureGroup
output evidenceSubnetNsgId string = environment.outputs.nsgId
output evidenceSubnetRouteId string = environment.outputs.routeId
output queryAssignmentId string = query.outputs.assignmentId
output pullAssignmentId string = pull.outputs.assignmentId
