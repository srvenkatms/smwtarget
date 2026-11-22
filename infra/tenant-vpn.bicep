targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
@minLength(1)
@maxLength(256)
param approvalReference string
param operatorGroupObjectId string
param administratorGroupObjectId string

module registration 'entra/vpn-registration.bicep' = {
  name: 'target-vpn-registration'
  params: { approvalReference: approvalReference }
}
module permissions 'entra/vpn-permissions.bicep' = {
  name: 'target-vpn-permissions'
  params: {
    appId: registration.outputs.appId
    approvalReference: approvalReference
    operatorGroupObjectId: operatorGroupObjectId
    administratorGroupObjectId: administratorGroupObjectId
  }
}

module preauthorization 'entra/vpn-preauthorization.bicep' = {
  name: 'target-vpn-preauthorization'
  params: {
    apiConfiguration: permissions.outputs.apiConfiguration
    scopeId: permissions.outputs.scopeId
  }
}

output audience string = permissions.outputs.audience
output servicePrincipalId string = permissions.outputs.servicePrincipalId
output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
