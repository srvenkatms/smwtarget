targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param readApproved bool = false
@minLength(4)
@maxLength(63)
param workspaceName string
param expectedWorkspaceId string
param expectedPrincipalId string

var target = loadJsonContent('../config/environment.json')
var approved = readApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[2] : fail('Explicit native-read approval and exact target context required.')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit native-read approval and exact target context required.')
}
resource site 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[0] : fail('Explicit native-read approval and exact target context required.')
}
resource app 'Microsoft.App/containerApps@2025-07-01' existing = {
  scope: platform
  name: 'ca-swutgt-evidence'
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  scope: data
  name: workspaceName
}
var admitted = app.identity.principalId == expectedPrincipalId && workspace.properties.customerId == expectedWorkspaceId && app.tags.managedBy == 'smwtarget'
module sentinel 'native-security-role.bicep' = {
  name: 'target-native-sentinel-read'
  scope: data
  params: {
    source: 'sentinel'
    principalId: admitted ? expectedPrincipalId : fail('Native reader app/workspace ownership differs from the verified baseline.')
    workspaceName: workspaceName
  }
}
module defender 'native-security-role.bicep' = {
  name: 'target-native-defender-read'
  scope: site
  params: {
    source: 'defender'
    principalId: admitted ? expectedPrincipalId : fail('Native reader app/workspace ownership differs from the verified baseline.')
    workspaceName: workspaceName
  }
}
output sentinelAssignmentId string = sentinel.outputs.assignmentId
output defenderAssignmentId string = defender.outputs.assignmentId
output workspaceGuid string = workspace.properties.customerId
