targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param evidenceAccessApproved bool = false

var approved = evidenceAccessApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
module association 'entra/evidence-reader-group.bicep' = {
  name: 'target-publisher-evidence-reader'
  params: {
    evidenceAccessApproved: approved ? true : fail('Explicit approval and the exact Target tenant/subscription are required.')
  }
}
output assignmentId string = association.outputs.assignmentId
