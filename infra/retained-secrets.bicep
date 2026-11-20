targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
@allowed(['westus3'])
param location string

var tags = {
  managedBy: 'smwtarget'
  environment: 'swutgt-retained-secrets'
  component: 'runtime-secret-store'
}
resource retained 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-swutgt-retained-secrets'
  location: location
  tags: tags
}
resource automation 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-github-actions'
  scope: resourceGroup('rg-swutgt-authentication')
}
resource approvalRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'smwtarget-runtime-vault-private-link-approval-v1')
  properties: {
    roleName: 'smwtarget Runtime Vault Private Link Approval'
    description: 'Read and approve private endpoint connections only; no secret access or vault configuration writes.'
    type: 'CustomRole'
    assignableScopes: [retained.id]
    permissions: [{
      actions: [
        'Microsoft.KeyVault/vaults/read'
        'Microsoft.KeyVault/vaults/PrivateEndpointConnectionsApproval/action'
      ]
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
module vault 'retained-vault.bicep' = {
  name: 'runtime-secret-store'
  scope: retained
  params: {
    location: location
    tenantId: allowedTenantId
    tags: tags
    automationPrincipalId: automation.properties.principalId
    approvalRoleId: approvalRole.id
  }
}

output expectedSubscription string = allowedSubscriptionId
output expectedTenant string = allowedTenantId
output vaultResourceId string = vault.outputs.vaultResourceId
output vaultUri string = vault.outputs.vaultUri
