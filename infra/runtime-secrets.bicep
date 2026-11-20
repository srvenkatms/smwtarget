targetScope = 'resourceGroup'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
@secure()
param hmiPayload object
@secure()
param edgePayload object
param expiresOn int

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: 'kv-swutgt-${uniqueString(subscription().id, 'runtime-secrets')}'
}
resource hmi 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'hmi-runtime'
  properties: {
    value: string(hmiPayload)
    contentType: 'application/json'
    attributes: { enabled: true, exp: expiresOn }
  }
}
resource edge 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: 'edge-runtime'
  properties: {
    value: string(edgePayload)
    contentType: 'application/json'
    attributes: { enabled: true, exp: expiresOn }
  }
}

output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
output hmiSecretUri string = hmi.properties.secretUriWithVersion
output edgeSecretUri string = edge.properties.secretUriWithVersion
