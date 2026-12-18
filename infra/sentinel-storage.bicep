param settings object
param publisherObjectId string
param workerIdentity object
param playbookIdentity object
resource worker 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-sentinel-worker'
}
resource playbook 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-sentinel-playbook'
}
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: settings.storageAccount
}
resource blobs 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}
resource iq 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobs
  name: 'sentinel-iq'
  properties: { publicAccess: 'None' }
}
resource notices 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobs
  name: 'sentinel-notifications'
  properties: { publicAccess: 'None' }
}
resource packages 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobs
  name: 'sentinel-packages'
  properties: { publicAccess: 'None' }
}
resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}
resource queue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueService
  name: 'sentinel-dispatch'
}
resource monitoringQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2023-05-01' = {
  parent: queueService
  name: 'sentinel-monitoring'
}
resource monitoringSender 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(monitoringQueue.id, worker.id, 'sentinel-monitoring-send')
  scope: monitoringQueue
  properties: {
    principalId: workerIdentity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a')
  }
}
resource monitoringReceiver 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(monitoringQueue.id, settings.evidencePrincipalId, 'sentinel-monitoring-process')
  scope: monitoringQueue
  properties: {
    principalId: settings.evidencePrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8a0f0c08-91a1-4084-bc3d-661d67233fed')
  }
}
resource monitoringPacketReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(iq.id, settings.evidencePrincipalId, 'sentinel-monitoring-packet-read')
  scope: iq
  properties: {
    principalId: settings.evidencePrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
  }
}
var blobContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var principals = [workerIdentity.principalId, playbookIdentity.principalId]
resource iqGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(iq.id, worker.id, 'sentinel-iq')
  scope: iq
  properties: { principalId: workerIdentity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource noticeGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(notices.id, playbook.id, 'sentinel-notifications')
  scope: notices
  properties: { principalId: playbookIdentity.principalId, principalType: 'ServicePrincipal', roleDefinitionId: blobContributor }
}
resource noticeVerification 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(notices.id, publisherObjectId, 'sentinel-notification-verification')
  scope: notices
  properties: {
    principalId: publisherObjectId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
  }
}
resource packagePublisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(packages.id, publisherObjectId, 'sentinel-package-publisher')
  scope: packages
  properties: { principalId: publisherObjectId, principalType: 'User', roleDefinitionId: blobContributor }
}
resource packageReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(packages.id, playbook.id, 'sentinel-package-reader')
  scope: packages
  properties: {
    principalId: playbookIdentity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
  }
}
resource queueSender 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(queue.id, playbook.id, 'sentinel-dispatch-send')
  scope: queue
  properties: {
    principalId: playbookIdentity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a')
  }
}
resource queueReceiver 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(queue.id, worker.id, 'sentinel-dispatch-process')
  scope: queue
  properties: {
    principalId: workerIdentity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8a0f0c08-91a1-4084-bc3d-661d67233fed')
  }
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: settings.workspaceName
}
resource health 'Microsoft.SecurityInsights/settings@2024-03-01' existing = {
  scope: workspace
  name: 'SentinelHealth'
}
resource healthDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: health
  name: 'target-sentinel-health'
  properties: {
    workspaceId: workspace.id
    logs: [{ categoryGroup: 'allLogs', enabled: true }]
  }
}
resource nativeRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'sentinel-incident-enrichment-read')
  properties: {
    roleName: 'Target Sentinel incident enrichment read'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: ['Microsoft.SecurityInsights/*/read'], dataActions: [] }]
  }
}
resource nativeGrants 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for i in range(0, 2): {
  name: guid(workspace.id, i == 0 ? worker.id : playbook.id, nativeRole.id)
  scope: workspace
  properties: { principalId: principals[i], principalType: 'ServicePrincipal', roleDefinitionId: nativeRole.id }
}]
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: settings.cosmosAccount
}
resource contextRead 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = [for collection in ['context', 'utility-configuration', 'monitoring-workflow']: {
  parent: cosmos
  name: guid(cosmos.id, worker.id, collection, 'sentinel-context-read')
  properties: {
    principalId: workerIdentity.principalId
    roleDefinitionId: '${cosmos.id}/sqlRoleDefinitions/00000000-0000-0000-0000-000000000001'
    scope: '${cosmos.id}/dbs/target/colls/${collection}'
  }
}]
resource casesRole 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-05-15' = {
  parent: cosmos
  name: guid(cosmos.id, 'sentinel-iq-case-index')
  properties: {
    roleName: 'Target Sentinel IQ case index create and read'
    type: 'CustomRole'
    assignableScopes: [cosmos.id]
    permissions: [{
      dataActions: [
        'Microsoft.DocumentDB/databaseAccounts/readMetadata'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read'
      ]
    }]
  }
}
resource casesGrant 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = {
  parent: cosmos
  name: guid(cosmos.id, worker.id, 'sentinel-iq-case-index')
  properties: {
    principalId: workerIdentity.principalId
    roleDefinitionId: casesRole.id
    scope: '${cosmos.id}/dbs/target/colls/cases'
  }
}
resource caseVerification 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = {
  parent: cosmos
  name: guid(cosmos.id, publisherObjectId, 'sentinel-iq-case-verification')
  properties: {
    principalId: publisherObjectId
    roleDefinitionId: '${cosmos.id}/sqlRoleDefinitions/00000000-0000-0000-0000-000000000001'
    scope: '${cosmos.id}/dbs/target/colls/cases'
  }
}
resource evidenceExport 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(iq.id, publisherObjectId, 'sentinel-history-export')
  scope: iq
  properties: { principalId: publisherObjectId, principalType: 'User', roleDefinitionId: blobContributor }
}
module procedureRead 'monitoring-knowledge-role.bicep' = {
  name: 'target-sentinel-procedure-reader'
  params: {
    principalId: workerIdentity.principalId
    storageAccountName: storage.name
  }
}
output workerPrincipalId string = workerIdentity.principalId
