targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param accessApproved bool = false
@allowed(['r1', 'r2', 'r3'])
param generation string
@minLength(2)
@maxLength(2)
param principalIds array
param foundation object
#disable-next-line secure-secrets-in-params // Resource identifiers only; never secret values.
param hmiSecretResourceId string
#disable-next-line secure-secrets-in-params // Resource identifiers only; never secret values.
param edgeSecretResourceId string
var target = loadJsonContent('../config/environment.json')
var approved = accessApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && startsWith(hmiSecretResourceId, '/subscriptions/${allowedSubscriptionId}/resourceGroups/') && startsWith(edgeSecretResourceId, '/subscriptions/${allowedSubscriptionId}/resourceGroups/')
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Exact target and explicit replacement access approval required.')
}
module permissions 'replacement-data-access.bicep' = {
  name: 'replacement-data-access-${generation}'
  scope: data
  params: {
    principalIds: principalIds
    registryName: foundation.registryName
    dcrName: foundation.dcrName
  }
}
module hmiSecret 'secret-role.bicep' = {
  name: 'replacement-hmi-secret-${generation}'
  scope: resourceGroup(split(hmiSecretResourceId, '/')[2], split(hmiSecretResourceId, '/')[4])
  params: {
    vaultName: approved ? split(hmiSecretResourceId, '/')[8] : fail('Exact replacement target required.')
    secretName: split(hmiSecretResourceId, '/')[10]
    principalId: principalIds[0]
  }
}
module edgeSecret 'secret-role.bicep' = {
  name: 'replacement-edge-secret-${generation}'
  scope: resourceGroup(split(edgeSecretResourceId, '/')[2], split(edgeSecretResourceId, '/')[4])
  params: {
    vaultName: approved ? split(edgeSecretResourceId, '/')[8] : fail('Exact replacement target required.')
    secretName: split(edgeSecretResourceId, '/')[10]
    principalId: principalIds[1]
  }
}
