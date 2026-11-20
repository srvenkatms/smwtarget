param principalId string
param roleId string

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: 'kv-swutgt-${uniqueString(subscription().id, 'runtime-secrets')}'
}
resource publication 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, 'actions-runtime-secret-publication-v1')
  scope: vault
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleId
    description: 'Explicitly approved runtime credential restore on this vault only; no delete or purge.'
  }
}

output assignmentId string = publication.id
