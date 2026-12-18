param settings object
param workerIdentity object
param playbookIdentity object
param sentinelPrincipalId string
param subnetId string
@minLength(64)
@maxLength(64)
param packageSha256 string
@minLength(71)
@maxLength(71)
param runtimeDigest string
var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-runtime' }
var appName = 'la-swutgt-sentinel'
resource hostStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'stswutsen${uniqueString(resourceGroup().id)}'
  location: 'westus3'
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: true
    publicNetworkAccess: 'Disabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'None' }
  }
}
resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' existing = {
  parent: hostStorage
  name: 'default'
}
resource content 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
  parent: fileService
  name: appName
  properties: { shareQuota: 5 }
}
var storageConnection = 'DefaultEndpointsProtocol=https;AccountName=${hostStorage.name};AccountKey=${hostStorage.listKeys().keys[0].value};EndpointSuffix=core.windows.net'
resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: 'asp-swutgt-sentinel'
  location: 'westus3'
  tags: tags
  kind: 'elastic'
  sku: { name: 'WS1', tier: 'WorkflowStandard', size: 'WS1', capacity: 1 }
}
resource connector 'Microsoft.Web/connections@2016-06-01' = {
  name: 'sentinel-managed-identity'
  location: 'westus3'
  tags: tags
  kind: 'V2'
  properties: {
    displayName: 'Target Sentinel managed identity'
    parameterValueType: 'Alternative'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', 'westus3', 'azuresentinel') }
  }
}
resource connectorAccess 'Microsoft.Web/connections/accessPolicies@2016-06-01' = {
  parent: connector
  name: playbookIdentity.principalId
  location: 'westus3'
  properties: {
    principal: {
      type: 'ActiveDirectory'
      identity: { objectId: playbookIdentity.principalId, tenantId: tenant().tenantId }
    }
  }
}
resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: appName
  location: 'westus3'
  tags: tags
  kind: 'functionapp,workflowapp'
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${playbookIdentity.id}': {} } }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    virtualNetworkSubnetId: subnetId
    vnetRouteAllEnabled: true
    vnetContentShareEnabled: true
    publicNetworkAccess: 'Enabled'
    siteConfig: {
      alwaysOn: true
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      scmMinTlsVersion: '1.2'
      ipSecurityRestrictionsDefaultAction: 'Deny'
      ipSecurityRestrictions: [{
        name: 'SentinelAccess', action: 'Allow', priority: 100, tag: 'ServiceTag', ipAddress: 'AzureSentinel'
      }]
      scmIpSecurityRestrictionsDefaultAction: 'Deny'
      appSettings: [
        { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
        { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'dotnet' }
        { name: 'APP_KIND', value: 'workflowApp' }
        { name: 'AzureWebJobsStorage', value: storageConnection }
        { name: 'WEBSITE_CONTENTAZUREFILECONNECTIONSTRING', value: storageConnection }
        { name: 'WEBSITE_CONTENTSHARE', value: content.name }
        { name: 'WEBSITE_CONTENTOVERVNET', value: '1' }
        { name: 'WEBSITE_VNET_ROUTE_ALL', value: '1' }
        { name: 'WEBSITE_NODE_DEFAULT_VERSION', value: '~20' }
        { name: 'WEBSITE_RUN_FROM_PACKAGE', value: 'https://${settings.storageAccount}.blob.core.windows.net/sentinel-packages/${packageSha256}.zip' }
        { name: 'WEBSITE_RUN_FROM_PACKAGE_BLOB_MI_RESOURCE_ID', value: playbookIdentity.id }
        { name: 'SENTINEL_CONNECTION_ID', value: connector.id }
        { name: 'SENTINEL_MANAGED_API_ID', value: subscriptionResourceId('Microsoft.Web/locations/managedApis', 'westus3', 'azuresentinel') }
        { name: 'SENTINEL_CONNECTION_RUNTIME', value: connector.properties.connectionRuntimeUrl }
        { name: 'SENTINEL_IDENTITY', value: playbookIdentity.id }
        { name: 'SENTINEL_STORAGE_ACCOUNT', value: settings.storageAccount }
        { name: 'SENTINEL_WORKSPACE_RESOURCE_ID', value: settings.workspaceResourceId }
        { name: 'SENTINEL_RULE_ID', value: settings.ruleId }
        { name: 'SENTINEL_EMAIL_ENDPOINT', value: settings.emailEndpoint }
        { name: 'SENTINEL_SENDER_ADDRESS', value: settings.senderAddress }
        { name: 'SENTINEL_RECIPIENT', value: 'srvenkat@microsoft.com' }
        { name: 'SENTINEL_SUBSCRIPTION', value: subscription().subscriptionId }
      ]
    }
  }
  dependsOn: [endpointDns, links, connectorAccess]
}
resource publishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = [for channel in ['ftp', 'scm']: {
  parent: app
  name: channel
  properties: { allow: false }
}]
resource runPermission 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, sentinelPrincipalId, 'sentinel-playbook-run')
  properties: {
    principalId: sentinelPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'f4c81013-99ee-4d62-a7ee-b3f1f648599a')
  }
}
var cloudId = resourceId('rg-swutgt-platform', 'Microsoft.Network/virtualNetworks', 'vnet-cloud')
var endpointSubnetId = '${cloudId}/subnets/snet-endpoints'
var services = ['blob', 'queue', 'table', 'file']
resource zones 'Microsoft.Network/privateDnsZones@2020-06-01' = [for service in ['queue', 'table', 'file']: {
  name: 'privatelink.${service}.core.windows.net'
  location: 'global'
  tags: tags
}]
resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for (service, i) in ['queue', 'table', 'file']: {
  parent: zones[i]
  name: 'cloud'
  location: 'global'
  properties: { virtualNetwork: { id: cloudId }, registrationEnabled: false }
}]
resource endpoints 'Microsoft.Network/privateEndpoints@2023-11-01' = [for service in services: {
  name: 'pe-sentinel-host-${service}'
  location: 'westus3'
  tags: tags
  properties: {
    subnet: { id: endpointSubnetId }
    privateLinkServiceConnections: [{
      name: service
      properties: { privateLinkServiceId: hostStorage.id, groupIds: [service] }
    }]
  }
}]
resource endpointDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-11-01' = [for (service, i) in services: {
  parent: endpoints[i]
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [{
      name: service
      properties: {
        privateDnsZoneId: service == 'blob' ? resourceId('rg-swutgt-u001-data', 'Microsoft.Network/privateDnsZones', 'privatelink.blob.core.windows.net') : resourceId('Microsoft.Network/privateDnsZones', 'privatelink.${service}.core.windows.net')
      }
    }]
  }
  dependsOn: [zones]
}]
resource dispatchEndpoint 'Microsoft.Network/privateEndpoints@2023-11-01' = {
  name: 'pe-sentinel-dispatch'
  location: 'westus3'
  tags: tags
  properties: {
    subnet: { id: endpointSubnetId }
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
    privateDnsZoneConfigs: [{
      name: 'queue'
      properties: { privateDnsZoneId: zones[0].id }
    }]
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
        image: '${settings.registryName}.azurecr.io/target-runtime@${runtimeDigest}'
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
  dependsOn: [dispatchDns]
}
output workflowId string = '${app.id}/hostruntime/runtime/webhooks/workflow/api/management/workflows/sentinel-intake'
