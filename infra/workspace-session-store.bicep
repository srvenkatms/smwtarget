param accountName string
param principalId string
resource account 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: accountName
}
resource database 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-05-15' existing = {
  parent: account
  name: 'target'
}
resource sessions 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-05-15' = {
  parent: database
  name: 'workspace-sessions'
  properties: {
    resource: {
      id: 'workspace-sessions'
      defaultTtl: 3600
      partitionKey: { paths: ['/partition'], kind: 'Hash' }
      // TTL requires consistent indexing; keep session and token payloads out of the index.
      indexingPolicy: {
        indexingMode: 'consistent'
        automatic: true
        includedPaths: [{ path: '/_ts/?' }]
        excludedPaths: [{ path: '/*' }]
      }
    }
  }
}
resource definition 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-05-15' = {
  parent: account
  name: guid(account.id, 'smwtarget-workspace-sessions')
  properties: {
    roleName: 'smwtarget-workspace-sessions'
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
  name: guid(sessions.id, principalId, definition.id)
  properties: {
    principalId: principalId
    roleDefinitionId: definition.id
    scope: '${account.id}/dbs/target/colls/workspace-sessions'
  }
}
