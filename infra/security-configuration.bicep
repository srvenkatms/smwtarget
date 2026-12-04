targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param configurationApproved bool = false
@description('Required approval record for this exact access/rule configuration, not an expired startup approval.')
@minLength(1)
@maxLength(256)
param approvalReference string
param workspaceName string
param deployNetworkReadAccess bool = false
param queryPrincipalId string = ''
param deployDetections bool = false
@description('Disabled by default, even when rule resources are deliberately created. Requires separate reviewed enablement/cost approval.')
param enableDetections bool = false
@allowed(['', 'r1', 'r2', 'r3'])
param replacementGeneration string = ''

var target = loadJsonContent('../config/environment.json')
var approved = configurationApproved && !empty(approvalReference) && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit security configuration approval and exact target context required.')
}
module access 'evidence-read-access.bicep' = if (deployNetworkReadAccess) {
  name: 'reviewed-network-evidence-reader'
  scope: data
  params: {
    workspaceName: workspaceName
    principalId: length(queryPrincipalId) == 36 ? queryPrincipalId : fail('Actual adopted Target API managed identity is required.')
    includeNetworkDiagnostics: true
  }
}
module detections 'security-detections.bicep' = if (deployDetections) {
  name: 'reviewed-lab-security-detections'
  scope: data
  params: {
    workspaceName: workspaceName
    enabled: enableDetections
    replacementGeneration: replacementGeneration
  }
}
output approval string = approvalReference
output detectionsEnabled bool = deployDetections && enableDetections
