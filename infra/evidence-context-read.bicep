param accountName string
param principalId string

resource account 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: accountName
}
resource definition 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-05-15' = {
  parent: account
  name: guid(account.id, 'smwtarget-context-point-reader')
  properties: {
    roleName: 'smwtarget-context-point-reader'
    type: 'CustomRole'
    assignableScopes: [account.id]
    permissions: [{
      dataActions: [
        'Microsoft.DocumentDB/databaseAccounts/readMetadata'
        'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read'
      ]
    }]
  }
}
resource assignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-05-15' = {
  parent: account
  name: guid(account.id, principalId, definition.id)
  properties: {
    principalId: principalId
    roleDefinitionId: definition.id
    scope: '${account.id}/dbs/target/colls/context'
  }
}
output assignmentId string = assignment.id
output definitionId string = definition.id
