param settings object
param workerIdentity object
param playbookIdentity object
param sentinelPrincipalId string
@minLength(1)
@maxLength(1000)
param callerCidrs array
@minLength(71)
@maxLength(71)
param runtimeDigest string
param workflowEnabled bool = true

var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-runtime' }
var image = '${settings.registryName}.azurecr.io/target-runtime@${runtimeDigest}'
var deliverySettings = {
  storageAccount: settings.storageAccount
  emailEndpoint: settings.emailEndpoint
  senderAddress: settings.senderAddress
}
resource connector 'Microsoft.Web/connections@2016-06-01' = {
  name: 'sentinel-managed-identity'
  location: 'westus3'
  tags: tags
  kind: 'V1'
  properties: {
    displayName: 'Target Sentinel managed identity'
    parameterValueType: 'Alternative'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', 'westus3', 'azuresentinel') }
  }
}
var cloudId = resourceId('rg-swutgt-platform', 'Microsoft.Network/virtualNetworks', 'vnet-cloud')
resource queueZone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.queue.core.windows.net'
  location: 'global'
  tags: tags
}
resource queueLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: queueZone
  name: 'cloud'
  location: 'global'
  properties: { virtualNetwork: { id: cloudId }, registrationEnabled: false }
}
resource dispatchEndpoint 'Microsoft.Network/privateEndpoints@2023-11-01' = {
  name: 'pe-sentinel-dispatch'
  location: 'westus3'
  tags: tags
  properties: {
    subnet: { id: '${cloudId}/subnets/snet-endpoints' }
    privateLinkServiceConnections: [{
      name: 'queue'
      properties: {
        privateLinkServiceId: resourceId('rg-swutgt-u001-data', 'Microsoft.Storage/storageAccounts', settings.storageAccount)
        groupIds: ['queue']
      }
    }]
  }
}
resource dispatchDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-11-01' = {
  parent: dispatchEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [{ name: 'queue', properties: { privateDnsZoneId: queueZone.id } }]
  }
}
resource delivery 'Microsoft.App/jobs@2025-07-01' = {
  name: 'job-swutgt-sentinel-dispatch'
  location: 'westus3'
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${playbookIdentity.id}': {}, '${settings.pullIdentityId}': {} }
  }
  properties: {
    environmentId: settings.environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      replicaRetryLimit: 0
      replicaTimeout: 300
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [{ server: '${settings.registryName}.azurecr.io', identity: settings.pullIdentityId }]
    }
    template: {
      containers: [{
        name: 'sentinel-dispatch'
        image: image
        command: ['python', '-m', 'target.sentinel_dispatch']
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
        env: [
          { name: 'AZURE_CLIENT_ID', value: playbookIdentity.clientId }
          { name: 'SENTINEL_DELIVERY_SETTINGS', value: string(deliverySettings) }
        ]
      }]
    }
  }
  dependsOn: [dispatchDns, queueLink]
}
resource deliveryRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'target-sentinel-private-delivery-v2')
  properties: {
    roleName: 'Target Sentinel private delivery job starter'
    description: 'Start and observe only the separately scoped delivery job; no job configuration, secrets or worker authority.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: [
        'Microsoft.App/jobs/read'
        'Microsoft.App/jobs/start/action'
        'Microsoft.App/jobs/executions/read'
        'Microsoft.App/jobs/execution/read'
      ]
      dataActions: []
    }]
  }
}
resource deliveryGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(delivery.id, playbookIdentity.principalId, deliveryRole.id)
  scope: delivery
  properties: {
    principalId: playbookIdentity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: deliveryRole.id
  }
}
resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: 'la-swutgt-sentinel'
  location: 'westus3'
  tags: tags
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${playbookIdentity.id}': {} } }
  properties: {
    state: workflowEnabled ? 'Enabled' : 'Disabled'
    definition: loadJsonContent('sentinel-playbook/sentinel-intake/workflow.json')
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: connector.id
            connectionName: connector.name
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', 'westus3', 'azuresentinel')
            connectionProperties: {
              authentication: { type: 'ManagedServiceIdentity', identity: playbookIdentity.id }
            }
          }
        }
      }
      workspaceResourceId: { value: settings.workspaceResourceId }
      ruleId: { value: settings.ruleId }
      dispatchJobId: { value: delivery.id }
      runtimeImage: { value: image }
      deliveryIdentityId: { value: playbookIdentity.id }
      deliveryClientId: { value: playbookIdentity.clientId }
      deliverySettings: { value: deliverySettings }
    }
    accessControl: {
      triggers: { allowedCallerIpAddresses: [for cidr in callerCidrs: { addressRange: cidr }] }
      contents: { allowedCallerIpAddresses: [{ addressRange: '0.0.0.0/32' }] }
    }
  }
  dependsOn: [deliveryGrant]
}
resource runPermission 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, sentinelPrincipalId, 'sentinel-playbook-run')
  properties: {
    principalId: sentinelPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'f4c81013-99ee-4d62-a7ee-b3f1f648599a')
  }
}
resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'sentinel-playbook'
  scope: playbook
  properties: {
    workspaceId: settings.workspaceResourceId
    logs: [{ category: 'WorkflowRuntime', enabled: true }]
    metrics: [{ category: 'AllMetrics', enabled: true }]
  }
}
resource worker 'Microsoft.App/containerApps@2025-07-01' = {
  name: 'ca-swutgt-sentinel-worker'
  location: 'westus3'
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${workerIdentity.id}': {}, '${settings.pullIdentityId}': {} }
  }
  properties: {
    environmentId: settings.environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: [{ server: '${settings.registryName}.azurecr.io', identity: settings.pullIdentityId }]
    }
    template: {
      containers: [{
        name: 'sentinel-worker'
        image: image
        command: ['python', '-m', 'target.sentinel_worker']
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
        env: [
          { name: 'AZURE_CLIENT_ID', value: workerIdentity.clientId }
          { name: 'SENTINEL_WORKER_SETTINGS', value: string(settings.workerSettings) }
        ]
      }]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
  dependsOn: [dispatchDns, queueLink]
}
output workflowId string = playbook.id
output dispatchJobId string = delivery.id
