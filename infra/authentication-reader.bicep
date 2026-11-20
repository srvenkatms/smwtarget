targetScope = 'subscription'

param principalId string

// Authentication validation only; this deliberately grants no deployment writes.
resource reader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, principalId, 'smwtarget-authentication-reader')
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'acdd72a7-3385-48ef-bd42-f606fba81ae7')
    description: 'Read-only Actions authentication bootstrap. Infrastructure deployment authorization is separate.'
  }
}
