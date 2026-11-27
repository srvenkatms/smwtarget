targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param creationApproved bool = false
@minLength(1)
@maxLength(256)
param approvalReference string
@minLength(36)
@maxLength(36)
param ownerObjectId string

var approved = creationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
module registrations 'entra/evidence-registration.bicep' = {
  name: 'target-owned-evidence-registrations'
  params: {
    approvalReference: approved ? approvalReference : fail('Explicit owned-registration approval and exact target required.')
    ownerObjectId: ownerObjectId
  }
}

output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
output apiAppId string = registrations.outputs.apiAppId
output spaAppId string = registrations.outputs.spaAppId
