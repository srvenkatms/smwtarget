targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false
@description('Independently verified existing portal system identity, not a new identity.')
@minLength(36)
@maxLength(36)
param principalId string
@minLength(4)
@maxLength(63)
param workspaceName string
@description('Required existing assignment setting, read before preview. No default that could erase a prior diagnostic-source opt-in.')
param includeNetworkDiagnostics bool

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit approval and exact target context required for Utility-Sync query scope.')
}
module query 'evidence-read-access.bicep' = {
  name: 'evidence-utility-sync-query'
  scope: data
  params: {
    principalId: principalId
    workspaceName: workspaceName
    includeNetworkDiagnostics: includeNetworkDiagnostics
    includeUtilitySync: true
  }
}
output assignmentId string = query.outputs.assignmentId
