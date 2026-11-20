targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
@allowed(['westus3'])
param location string
@minLength(40)
@maxLength(40)
@description('Exact reviewed environment.yml commit. A later main merge commit requires explicit trust rotation.')
param approvedWorkflowSha string

resource authentication 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-swutgt-authentication'
  location: location
  tags: {
    managedBy: 'smwtarget'
    environment: 'swutgt-authentication'
    component: 'actions-identity'
  }
}

module federation 'automation-identity.bicep' = {
  name: 'actions-federation'
  scope: authentication
  params: {
    location: location
    approvedWorkflowSha: approvedWorkflowSha
  }
}

module reader 'authentication-reader.bicep' = {
  name: 'actions-authentication-reader'
  params: {
    principalId: federation.outputs.principalId
  }
}

output tenantId string = allowedTenantId
output subscriptionId string = allowedSubscriptionId
output clientId string = federation.outputs.clientId
output principalId string = federation.outputs.principalId
output identityResourceId string = federation.outputs.identityResourceId
output trustedSubject string = federation.outputs.trustedSubject
