import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param providerInvocationApproved bool = false
param principalId string

var target = loadJsonContent('../config/environment.json')
var approved = providerInvocationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]
var roleName = guid(resourceGroup().id, 'monitoring-provider-inference')

resource app 'Microsoft.App/containerApps@2025-07-01' existing = {
  name: 'ca-swutgt-evidence'
}
resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: approved ? 'ai-swutgt-monitor-${uniqueString(resourceGroup().id)}' : fail('Explicit account-wide provider invocation approval and exact Target platform group required.')
}
resource providerRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: approved ? roleName : fail('Provider invocation permission is disabled until explicitly approved.')
  properties: {
    roleName: 'smwtarget-monitoring-provider-inference'
    description: 'Provider-model invocation on the existing Monitoring account; not a per-utility or per-model authorization boundary.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: []
      notActions: []
      dataActions: ['Microsoft.CognitiveServices/accounts/AIServices/providers/action']
      notDataActions: []
    }]
  }
}
resource providerAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(account.id, principalId, 'monitoring-provider-inference-approved')
  scope: account
  properties: {
    principalId: principalId == app.identity.principalId ? principalId : fail('Only the existing evidence app managed identity may receive provider invocation access.')
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', providerRole.name)
  }
}

output assignmentId string = providerAccess.id
output roleDefinitionId string = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', providerRole.name)
