targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param integrationApproved bool = false
var approved = integrationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? 'rg-swutgt-u001-data' : fail('Explicit approval and exact Target tenant/subscription required.')
}
module identities 'sentinel-identity-resources.bicep' = {
  name: 'target-sentinel-retained-identities'
  scope: data
}
output workerIdentity object = identities.outputs.workerIdentity
output playbookIdentity object = identities.outputs.playbookIdentity
