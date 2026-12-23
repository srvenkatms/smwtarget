param accountName string
@minValue(1)
@maxValue(50)
param modelCapacity int
@minValue(1)
@maxValue(50)
param decisionCapacity int = 50
@minValue(1)
@maxValue(50)
param reasoningCapacity int = 50
param principalId string = ''

resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = {
  name: accountName
}
resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: account
  name: 'target-monitoring-mini'
  sku: { name: 'GlobalStandard', capacity: modelCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-4.1-mini', version: '2025-04-14' }
    versionUpgradeOption: 'NoAutoUpgrade'
    raiPolicyName: 'Microsoft.DefaultV2'
  }
}
output modelId string = model.id
resource decision 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: account
  name: 'target-monitoring-decision-1-1'
  sku: { name: 'GlobalStandard', capacity: decisionCapacity }
  properties: {
    model: { format: 'Microsoft', name: 'Microsoft-Decision-1.1', version: '1' }
    versionUpgradeOption: 'NoAutoUpgrade'
  }
  // Model writes share an account-level provider lock, even for different deployment names.
  dependsOn: [model]
}
resource reasoning 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: account
  name: 'target-reasoning-6-1'
  sku: { name: 'GlobalStandard', capacity: reasoningCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-6.1-sol', version: '2026-09-29' }
    versionUpgradeOption: 'NoAutoUpgrade'
    raiPolicyName: 'Microsoft.DefaultV2'
  }
  dependsOn: [decision]
}
resource decisionRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = if (!empty(principalId)) {
  name: guid(resourceGroup().id, 'monitoring-decision-inference')
  properties: {
    roleName: 'smwtarget-monitoring-decision-inference'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: []
      dataActions: ['Microsoft.CognitiveServices/accounts/OpenAI/decisions/write']
    }]
  }
}
resource decisionAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(principalId)) {
  name: guid(account.id, principalId, 'monitoring-decision-inference')
  scope: account
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', decisionRole!.name)
  }
  dependsOn: [reasoning]
}
output decisionModelId string = decision.id
output reasoningModelId string = reasoning.id
