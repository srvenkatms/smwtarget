param principalId string
param deployModel bool
param deployAgent bool
param modelCapacity int
var suffix = uniqueString(resourceGroup().id)
var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'monitoring' }
var manifest = loadJsonContent('../config/monitoring-agent.json')
var reconcilerImage = 'mcr.microsoft.com/azure-cli@sha256:8550807cc15963832b087e566033e82f4b0f9cedd99f2ad2b7d31dd7217be5b3'
var reconcilerCommand = 'printf \'%s\' "$RECONCILER" | base64 -d > /tmp/target-agent-reconcile.py && python3 /tmp/target-agent-reconcile.py'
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
resource agent 'Microsoft.ContainerInstance/containerGroups@2023-05-01' = if (deployAgent) {
  name: 'aci-swutgt-monitor-${uniqueString(string(manifest), loadTextContent('../scripts/foundry_reconcile.py'), reconcilerImage, reconcilerCommand)}'
  location: 'westus3'
  tags: tags
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${deployer.id}': {} } }
  properties: {
    osType: 'Linux'
    restartPolicy: 'Never'
    containers: [
      {
        name: 'reconcile'
        properties: {
          image: reconcilerImage
          resources: { requests: { cpu: 1, memoryInGB: 1 } }
          environmentVariables: [
            { name: 'PROJECT_ENDPOINT', value: 'https://${account.name}.services.ai.azure.com/api/projects/${project.name}' }
            { name: 'AGENT_MANIFEST', value: base64(string(manifest)) }
            { name: 'RECONCILER', value: base64(loadTextContent('../scripts/foundry_reconcile.py')) }
            { name: 'MANAGED_IDENTITY_CLIENT_ID', value: deployer.properties.clientId }
            { name: 'AZ_SCRIPTS_OUTPUT_PATH', value: '/tmp/agent-receipt.json' }
          ]
          command: [
            '/bin/sh'
            '-c'
            reconcilerCommand
          ]
        }
      }
    ]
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
output agentReconcilerName string = deployAgent ? agent!.name : ''
output emailEndpoint string = communication.properties.hostName
output senderAddress string = 'DoNotReply@${domain.properties.mailFromSenderDomain}'
