param principalId string
param deployModel bool
param deployAgent bool
param modelCapacity int
var suffix = uniqueString(resourceGroup().id)
var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'monitoring' }
var manifest = loadJsonContent('../config/monitoring-agent.json')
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
resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = if (deployModel) {
  parent: account
  name: 'target-monitoring-mini'
  sku: { name: 'GlobalStandard', capacity: modelCapacity }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-4.1-mini', version: '2025-04-14' }
    versionUpgradeOption: 'NoAutoUpgrade'
    raiPolicyName: 'Microsoft.DefaultV2'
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
resource agent 'Microsoft.Resources/deploymentScripts@2023-08-01' = if (deployAgent) {
  name: 'target-monitoring-agent-definition'
  location: 'westus3'
  kind: 'AzureCLI'
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${deployer.id}': {} } }
  properties: {
    azCliVersion: '2.80.0'
    retentionInterval: 'P1D'
    cleanupPreference: 'Always'
    timeout: 'PT10M'
    forceUpdateTag: uniqueString(string(manifest), loadTextContent('../scripts/foundry_reconcile.py'))
    environmentVariables: [
      { name: 'PROJECT_ENDPOINT', value: 'https://${account.name}.services.ai.azure.com/api/projects/${project.name}' }
      { name: 'AGENT_MANIFEST', value: base64(string(manifest)) }
      { name: 'RECONCILER', value: base64(loadTextContent('../scripts/foundry_reconcile.py')) }
    ]
    scriptContent: '''
      set -eu
      printf '%s' "$RECONCILER" | base64 -d > /tmp/target-agent-reconcile.py
      python /tmp/target-agent-reconcile.py
    '''
  }
  dependsOn: [deploymentRole, model]
}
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
output agentVersion string = deployAgent ? string(agent!.properties.outputs.version) : ''
output emailEndpoint string = communication.properties.hostName
output senderAddress string = 'DoNotReply@${domain.properties.mailFromSenderDomain}'
