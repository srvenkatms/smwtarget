import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false
param principalId string

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]
var definitionRoleName = guid(resourceGroup().id, 'monitoring-agent-definition')

resource app 'Microsoft.App/containerApps@2025-07-01' existing = {
  name: 'ca-swutgt-evidence'
}
resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: approved ? 'ai-swutgt-monitor-${uniqueString(resourceGroup().id)}' : fail('Explicit project-scoped invocation-write approval and exact target group required.')
}
resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' existing = {
  parent: account
  name: 'target-monitoring'
}
resource approvedInvokeDefinitionRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, principalId, 'monitoring-agent-definition-invocation-approved')
  scope: project
  properties: {
    principalId: principalId == app.identity.principalId ? principalId : fail('Only the existing evidence app managed identity may receive this grant.')
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', definitionRoleName)
  }
}
output assignmentId string = approvedInvokeDefinitionRole.id
