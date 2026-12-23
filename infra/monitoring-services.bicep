param principalId string
param deployModel bool
param deployAgent bool
param modelCapacity int
var suffix = uniqueString(resourceGroup().id)
var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'monitoring' }
resource account 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: 'ai-swutgt-monitor-${suffix}'
  location: 'westus3'
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  tags: tags
  properties: {
    allowProjectManagement: true
    customSubDomainName: 'ai-swutgt-monitor-${suffix}'
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}
resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: account
  name: 'target-monitoring'
  location: 'westus3'
  identity: { type: 'SystemAssigned' }
  properties: { displayName: 'Target Monitoring', description: 'Read-only, source-grounded simulated water utility monitoring.' }
}
module model 'monitoring-model-deployment.bicep' = if (deployModel) {
  name: 'target-monitoring-model'
  params: {
    accountName: account.name
    modelCapacity: modelCapacity
    principalId: principalId
  }
  dependsOn: [project]
}
resource deployer 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-swutgt-monitor-deployer'
  location: 'westus3'
  tags: tags
}
resource definitionRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'monitoring-agent-definition')
  properties: {
    roleName: 'smwtarget-monitoring-agent-definition'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: []
      dataActions: [
        'Microsoft.CognitiveServices/accounts/AIServices/agents/read'
        'Microsoft.CognitiveServices/accounts/AIServices/agents/write'
        'Microsoft.CognitiveServices/accounts/AIServices/responses/write'
      ]
    }]
  }
}
resource responseRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'monitoring-agent-responses')
  properties: {
    roleName: 'smwtarget-monitoring-agent-responses'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: []
      dataActions: [
        'Microsoft.CognitiveServices/accounts/AIServices/agents/read'
        'Microsoft.CognitiveServices/accounts/AIServices/responses/write'
      ]
    }]
  }
}
resource deploymentRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, deployer.id, 'agent-definition-deployment')
  scope: project
  properties: {
    principalId: deployer.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', definitionRole.name)
  }
}
resource invokeRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, principalId, 'monitoring-agent-invocation')
  scope: project
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', responseRole.name)
  }
}
// Version-pinned Responses calls required agents/write; owner-approved POC grant, not consumer-only.
resource approvedInvokeDefinitionRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, principalId, 'monitoring-agent-definition-invocation-approved')
  scope: project
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', definitionRole.name)
  }
}
var target = loadJsonContent('../config/environment.json')
module agents 'cyber-impact-agent.bicep' = [for name in [
  'target-plant-assessment'
  'target-cyber-impact'
  'target-operator-coach'
  'target-response-coordinator'
  'target-exposure-assessor'
]: if (deployAgent) {
  name: 'publish-${name}'
  params: {
    allowedTenantId: target.tenantId
    allowedSubscriptionId: target.subscriptionId
    definitionApproved: true
    agentName: name
  }
  dependsOn: [deploymentRole, model]
}]
resource email 'Microsoft.Communication/emailServices@2023-04-01' = {
  name: 'email-swutgt-${suffix}'
  location: 'global'
  tags: tags
  properties: { dataLocation: 'United States' }
}
resource domain 'Microsoft.Communication/emailServices/domains@2023-04-01' = {
  parent: email
  name: 'AzureManagedDomain'
  location: 'global'
  properties: { domainManagement: 'AzureManaged', userEngagementTracking: 'Disabled' }
}
resource communication 'Microsoft.Communication/communicationServices@2023-04-01' = {
  name: 'acs-swutgt-${suffix}'
  location: 'global'
  tags: tags
  properties: { dataLocation: 'United States', linkedDomains: [domain.id] }
}
resource mailRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'monitoring-email-send')
  properties: {
    roleName: 'smwtarget-monitoring-email-send'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: [
        'Microsoft.Communication/CommunicationServices/Read'
        'Microsoft.Communication/CommunicationServices/Write'
      ]
    }]
  }
}
resource mailAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(communication.id, principalId, 'monitoring-email-send')
  scope: communication
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', mailRole.name)
  }
}
output projectEndpoint string = 'https://${account.name}.services.ai.azure.com/api/projects/${project.name}'
output agentReconcilerName string = ''
output agentReconcilerNames array = [for (name, index) in [
  'target-plant-assessment'
  'target-cyber-impact'
  'target-operator-coach'
  'target-response-coordinator'
  'target-exposure-assessor'
]: deployAgent ? agents[index]!.outputs.reconcilerName : '']
output emailEndpoint string = communication.properties.hostName
output senderAddress string = 'DoNotReply@${domain.properties.mailFromSenderDomain}'
