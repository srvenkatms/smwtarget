targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'

param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false
@allowed(['westus3'])
param location string
@description('Existing workspace tags and features, independently read before preview.')
param settings object

var target = loadJsonContent('../config/environment.json')
var policy = loadJsonContent('../config/workspace-query-access.json')
var expectedId = '/subscriptions/${allowedSubscriptionId}/resourceGroups/${target.resourceGroups[1]}/providers/Microsoft.OperationalInsights/workspaces/${policy.workspaceName}'
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && toLower(policy.workspaceResourceId) == toLower(expectedId) && !empty(policy.approvalReference)

resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit approval and the exact Target workspace context are required.')
}
module workspace 'workspace.bicep' = {
  name: 'workspace-query-access'
  scope: data
  params: {
    location: location
    tags: settings.tags
    workspaceName: policy.workspaceName
    retainedFeatures: settings.features
  }
}
output workspaceId string = workspace.outputs.id
output customerId string = workspace.outputs.customerId
output publicQueryAccess string = workspace.outputs.publicQueryAccess
output approvalReference string = policy.approvalReference
