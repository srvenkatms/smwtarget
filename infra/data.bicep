param location string
param tags object
param endpointSubnetId string
param cloudVnetId string
param enableSentinel bool
param publisherObjectId string
param runtimeVaultResourceId string
param notificationEmails array
param workspaceName string = ''
var suffix = uniqueString(subscription().id, resourceGroup().id)
var evidenceColumns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'ObservedAt', type: 'datetime' }
  { name: 'EventId', type: 'string' }
  { name: 'UtilityId', type: 'string' }
  { name: 'Source', type: 'string' }
  { name: 'Kind', type: 'string' }
  { name: 'Payload', type: 'string' }
  { name: 'Simulation', type: 'boolean' }
  { name: 'SchemaVersion', type: 'string' }
]
module workspaceDefinition 'workspace.bicep' = {
  name: 'workspace-definition'
  params: { location: location, tags: tags, workspaceName: workspaceName }
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: empty(workspaceName) ? 'law-target-${suffix}' : workspaceName
}
resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: 'TargetEvidence_CL'
  properties: {
    plan: 'Analytics'
    retentionInDays: 30
    schema: {
      name: 'TargetEvidence_CL'
      columns: evidenceColumns
    }
  }
  dependsOn: [workspaceDefinition]
}
resource dce 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: 'dce-target'
  location: location
  tags: tags
  properties: { networkAcls: { publicNetworkAccess: 'Disabled' } }
}
resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-target-evidence'
  location: location
  tags: tags
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      'Custom-TargetEvidence': {
        columns: evidenceColumns
      }
    }
    destinations: { logAnalytics: [{ name: 'evidence', workspaceResourceId: workspaceDefinition.outputs.id }] }
    dataFlows: [{
      streams: ['Custom-TargetEvidence']
      destinations: ['evidence']
      transformKql: 'source'
      outputStream: 'Custom-TargetEvidence_CL'
    }]
  }
  dependsOn: [table]
}
resource hostDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-target-hosts'
  location: location
  tags: tags
  properties: {
    dataCollectionEndpointId: dce.id
    dataSources: {
      windowsEventLogs: [{
        name: 'selected-windows-events'
        streams: ['Microsoft-Event']
        xPathQueries: [
          'Security!*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4672 or EventID=4688 or EventID=1102)]]'
          'System!*[System[(Level=1 or Level=2 or Level=3)]]'
          'Application!*[System[(Level=1 or Level=2 or Level=3)]]'
        ]
      }]
      syslog: [{
        name: 'selected-linux-events'
        streams: ['Microsoft-Syslog']
        facilityNames: ['auth', 'authpriv', 'daemon', 'syslog', 'user']
        logLevels: ['Debug', 'Info', 'Notice', 'Warning', 'Error', 'Critical', 'Alert', 'Emergency']
      }]
    }
    destinations: { logAnalytics: [{ name: 'hosts', workspaceResourceId: workspaceDefinition.outputs.id }] }
    dataFlows: [{
      streams: ['Microsoft-Event', 'Microsoft-Syslog']
      destinations: ['hosts']
    }]
  }
}
resource ampls 'Microsoft.Insights/privateLinkScopes@2021-07-01-preview' = {
  name: 'ampls-target'
  location: 'global'
  tags: tags
  properties: {
    accessModeSettings: { ingestionAccessMode: 'PrivateOnly', queryAccessMode: 'PrivateOnly' }
  }
}
resource scopedWorkspace 'Microsoft.Insights/privateLinkScopes/scopedResources@2021-07-01-preview' = {
  parent: ampls
  name: 'workspace'
  properties: { linkedResourceId: workspaceDefinition.outputs.id }
  // These operations also update workspace metadata; parallel writes can conflict.
  dependsOn: [table, sentinel]
}
resource scopedDce 'Microsoft.Insights/privateLinkScopes/scopedResources@2021-07-01-preview' = {
  parent: ampls
  name: 'dce'
  properties: { linkedResourceId: dce.id }
}
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'sttgt${suffix}'
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    publicNetworkAccess: 'Disabled'
    networkAcls: { defaultAction: 'Deny', bypass: 'None' }
  }
}
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    isVersioningEnabled: true
    deleteRetentionPolicy: { enabled: true, days: 14 }
    containerDeleteRetentionPolicy: { enabled: true, days: 14 }
  }
}
resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for name in ['evidence', 'approved-knowledge', 'context-versions', 'case-files']: {
  parent: blobs
  name: name
  properties: { publicAccess: 'None' }
}]
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' = {
  name: 'cosmos-target-${suffix}'
  location: location
  tags: tags
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    locations: [{ locationName: location, failoverPriority: 0, isZoneRedundant: false }]
    capabilities: [{ name: 'EnableServerless' }]
    publicNetworkAccess: 'Disabled'
    disableLocalAuth: true
    minimalTlsVersion: 'Tls12'
    consistencyPolicy: { defaultConsistencyLevel: 'Session' }
    backupPolicy: { type: 'Periodic', periodicModeProperties: { backupIntervalInMinutes: 240, backupRetentionIntervalInHours: 24 } }
  }
}
resource db 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' = {
  parent: cosmos
  name: 'target'
  properties: { resource: { id: 'target' } }
}
resource sqlContainers 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = [for name in ['context', 'cases']: {
  parent: db
  name: name
  properties: {
    resource: {
      id: name
      partitionKey: { paths: ['/utilityId'], kind: 'Hash' }
      indexingPolicy: { automatic: true, indexingMode: 'consistent', includedPaths: [{ path: '/*' }], excludedPaths: [{ path: '/"_etag"/?' }] }
    }
  }
}]
resource search 'Microsoft.Search/searchServices@2023-11-01' = {
  name: 'search-target-${suffix}'
  location: location
  tags: tags
  sku: { name: 'basic' }
  identity: { type: 'SystemAssigned' }
  properties: {
    replicaCount: 1
    partitionCount: 1
    hostingMode: 'default'
    publicNetworkAccess: 'disabled'
    disableLocalAuth: true
  }
}
resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: 'acrtgt${suffix}'
  location: location
  tags: tags
  sku: { name: 'Premium' }
  properties: {
    adminUserEnabled: false
    publicNetworkAccess: 'Disabled'
    networkRuleSet: { defaultAction: 'Deny' }
    networkRuleBypassOptions: 'None'
    dataEndpointEnabled: true
    policies: { azureADAuthenticationAsArmPolicy: { status: 'enabled' } }
  }
}
var targets = [
  { name: 'runtime-vault', id: runtimeVaultResourceId, group: 'vault', zones: ['privatelink.vaultcore.azure.net'] }
  { name: 'blob', id: storage.id, group: 'blob', zones: ['privatelink.blob.${environment().suffixes.storage}'] }
  { name: 'cosmos', id: cosmos.id, group: 'Sql', zones: ['privatelink.documents.azure.com'] }
  { name: 'search', id: search.id, group: 'searchService', zones: ['privatelink.search.windows.net'] }
  { name: 'registry', id: registry.id, group: 'registry', zones: ['privatelink.azurecr.io'] }
  { name: 'monitor', id: ampls.id, group: 'azuremonitor', zones: [
    'privatelink.monitor.azure.com'
    'privatelink.oms.opinsights.azure.com'
    'privatelink.ods.opinsights.azure.com'
    'privatelink.agentsvc.azure-automation.net'
    'privatelink.blob.${environment().suffixes.storage}'
  ] }
]
var zoneNames = [
  'privatelink.vaultcore.azure.net'
  'privatelink.blob.${environment().suffixes.storage}'
  'privatelink.documents.azure.com'
  'privatelink.search.windows.net'
  'privatelink.azurecr.io'
  'privatelink.monitor.azure.com'
  'privatelink.oms.opinsights.azure.com'
  'privatelink.ods.opinsights.azure.com'
  'privatelink.agentsvc.azure-automation.net'
]
resource dnsZones 'Microsoft.Network/privateDnsZones@2020-06-01' = [for name in zoneNames: {
  name: name
  location: 'global'
  tags: tags
}]
resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for (name, i) in zoneNames: {
  parent: dnsZones[i]
  name: 'cloud'
  location: 'global'
  properties: { virtualNetwork: { id: cloudVnetId }, registrationEnabled: false }
}]
resource endpoints 'Microsoft.Network/privateEndpoints@2023-11-01' = [for target in targets: {
  name: 'pe-${target.name}'
  location: location
  tags: tags
  properties: {
    subnet: { id: endpointSubnetId }
    privateLinkServiceConnections: [{
      name: target.name
      properties: {
        #disable-next-line use-resource-id-functions
        privateLinkServiceId: target.id
        groupIds: [target.group]
      }
    }]
  }
  dependsOn: [scopedDce, scopedWorkspace]
}]
resource zoneGroups 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-11-01' = [for (target, i) in targets: {
  parent: endpoints[i]
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [for name in target.zones: {
      name: replace(name, '.', '-')
      properties: { privateDnsZoneId: resourceId('Microsoft.Network/privateDnsZones', name) }
    }]
  }
  dependsOn: [dnsZones]
}]
resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = if (enableSentinel) {
  name: 'default'
  scope: workspace
  properties: { customerManagedKey: false }
  dependsOn: [table]
}
resource blobPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for i in [1, 2]: {
  name: guid(containers[i].id, publisherObjectId, 'blob-publisher')
  scope: containers[i]
  properties: {
    principalId: publisherObjectId
    principalType: 'Group'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
  }
}]
resource cosmosPublisher 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = {
  parent: cosmos
  name: guid(cosmos.id, publisherObjectId, 'context-publisher')
  properties: {
    principalId: publisherObjectId
    roleDefinitionId: '${cosmos.id}/sqlRoleDefinitions/00000000-0000-0000-0000-000000000002'
    scope: '${cosmos.id}/dbs/target/colls/context'
  }
  dependsOn: [sqlContainers[0]]
}
resource searchPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(search.id, publisherObjectId, 'search-schema')
  scope: search
  properties: {
    principalId: publisherObjectId
    principalType: 'Group'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7ca78c08-252a-4471-8644-bb5ff32d4ba0')
  }
}
resource acrPublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, publisherObjectId, 'image-publisher')
  scope: registry
  properties: {
    principalId: publisherObjectId
    principalType: 'Group'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8311e382-0749-4cb8-b61a-304f252e45ec')
  }
}
resource actionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'target-monitoring-notifications'
  location: 'global'
  tags: tags
  properties: {
    groupShortName: 'TargetOps'
    enabled: true
    emailReceivers: [for (email, i) in notificationEmails: {
      name: 'approved-operator-${i}'
      emailAddress: email
      useCommonAlertSchema: true
    }]
  }
}
resource health 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: 'target-collection-freshness'
  location: location
  tags: tags
  properties: {
    displayName: 'Target missing process or HMI collection'
    severity: 1
    enabled: true
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    scopes: [workspaceDefinition.outputs.id]
    autoMitigate: true
    actions: { actionGroups: [actionGroup.id] }
    criteria: {
      allOf: [{
        query: '''
let expected = datatable(Source:string)["plant","hmi"];
let seen = TargetEvidence_CL | where ObservedAt > ago(10m)
| where Kind in ("process","hmi-audit","hmi-health") | summarize Last=max(ObservedAt) by Source;
expected | join kind=leftouter seen on Source | where isnull(Last)
'''
        timeAggregation: 'Count'
        operator: 'GreaterThan'
        threshold: 0
        failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
      }]
    }
  }
  dependsOn: [table]
}
resource processAlert 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: 'target-process-bounds'
  location: location
  tags: tags
  properties: {
    displayName: 'Target deterministic tank or chlorine bounds'
    severity: 2
    enabled: true
    evaluationFrequency: 'PT5M'
    windowSize: 'PT5M'
    scopes: [workspaceDefinition.outputs.id]
    autoMitigate: true
    actions: { actionGroups: [actionGroup.id] }
    criteria: {
      allOf: [{
        query: '''
TargetEvidence_CL | where Kind == "process" and ObservedAt > ago(5m) | summarize arg_max(ObservedAt, *) by EventId
| extend p=parse_json(Payload)
| where todouble(p.TankLevelPct) < 10 or todouble(p.TankLevelPct) > 95
or todouble(p.ClResidual) < 0.2 or todouble(p.ClResidual) > 4
'''
        timeAggregation: 'Count'
        operator: 'GreaterThan'
        threshold: 0
        failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
      }]
    }
  }
  dependsOn: [table]
}
output dcrName string = dcr.name
output hostDcrId string = hostDcr.id
output dceId string = dce.id
output registryName string = registry.name
output foundation object = {
  runtimeVaultUrl: 'https://${last(split(runtimeVaultResourceId, '/'))}${environment().suffixes.keyvaultDns}'
  workspaceId: workspaceDefinition.outputs.id
  workspaceCustomerId: workspaceDefinition.outputs.customerId
  dceId: dce.id
  dceEndpoint: dce.properties.logsIngestion.endpoint
  dcrImmutableId: dcr.properties.immutableId
  storageUrl: storage.properties.primaryEndpoints.blob
  cosmosUrl: cosmos.properties.documentEndpoint
  searchUrl: 'https://${search.name}.search.windows.net'
  registry: registry.properties.loginServer
  registryDataEndpoints: registry.properties.dataEndpointHostNames
  cosmosRegionalEndpoints: map(cosmos.properties.readLocations, region => region.documentEndpoint)
}
