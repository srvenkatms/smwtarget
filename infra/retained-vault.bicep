param location string
param tenantId string
param tags object
param automationPrincipalId string
param approvalRoleId string

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-swutgt-${uniqueString(subscription().id, 'runtime-secrets')}'
  location: location
  tags: tags
  properties: {
    tenantId: tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
      ipRules: []
      virtualNetworkRules: []
    }
    accessPolicies: []
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
  }
}

resource approvalGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, 'actions-private-link-approval')
  scope: vault
  properties: {
    principalId: automationPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: approvalRoleId
    description: 'Dedicated Actions identity can approve the lab-side endpoint on this retained vault only.'
  }
}

output vaultResourceId string = vault.id
output vaultUri string = vault.properties.vaultUri
