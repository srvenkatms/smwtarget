targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string

resource retained 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: 'rg-swutgt-retained-secrets'
}
resource automation 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-github-actions'
  scope: resourceGroup('rg-swutgt-authentication')
}
resource publicationRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'smwtarget-runtime-secret-publication-v1')
  properties: {
    roleName: 'smwtarget Runtime Secret ARM Publication'
    description: 'Management-plane secret read/write only, assigned on the dedicated retained runtime vault.'
    type: 'CustomRole'
    assignableScopes: [retained.id]
    permissions: [{
      actions: [
        'Microsoft.KeyVault/vaults/secrets/read'
        'Microsoft.KeyVault/vaults/secrets/write'
      ]
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
module grant 'runtime-secret-grant.bicep' = {
  name: 'runtime-secret-publication-grant'
  scope: retained
  params: {
    principalId: automation.properties.principalId
    roleId: publicationRole.id
  }
}

output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
output roleDefinitionId string = publicationRole.id
output assignmentId string = grant.outputs.assignmentId
