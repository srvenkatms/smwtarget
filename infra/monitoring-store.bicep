param accountName string
param principalId string
resource account 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: accountName
}
resource database 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' existing = {
  parent: account
  name: 'target'
}
resource workflow 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = {
  parent: database
  name: 'monitoring-workflow'
  properties: {
    resource: {
      id: 'monitoring-workflow'
      partitionKey: { paths: ['/utilityId'], kind: 'Hash' }
      indexingPolicy: { indexingMode: 'none', automatic: false }
    }
  }
}
resource definition 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-05-15' = {
  parent: account
  name: guid(account.id, 'smwtarget-monitoring-workflow')
  properties: {
    roleName: 'smwtarget-monitoring-workflow'
    type: 'CustomRole'
    assignableScopes: [account.id]
    permissions: [{
      dataActions: [
        'Microsoft.DocumentDB/databaseAccounts/readMetadata'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/replace'
      ]
    }]
  }
}
resource assignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = {
  parent: account
  name: guid(workflow.id, principalId, definition.id)
  properties: {
    principalId: principalId
    roleDefinitionId: definition.id
    scope: '${account.id}/dbs/target/colls/monitoring-workflow'
  }
  dependsOn: [workflow]
}
