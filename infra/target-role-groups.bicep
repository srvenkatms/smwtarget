targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param creationApproved bool = false
param apiAppId string
param spaAppId string
param ownerObjectId string
@minLength(1)
param fullMemberObjectIds array
param retainedApiRoles array

var approved = creationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
module groups 'entra/target-role-groups.bicep' = {
  name: 'target-application-role-groups'
  params: {
    apiAppId: approved ? apiAppId : fail('Explicit approval and exact Target tenant/subscription are required.')
    spaAppId: spaAppId
    ownerObjectId: ownerObjectId
    fullMemberObjectIds: fullMemberObjectIds
    retainedApiRoles: retainedApiRoles
  }
}
output fullGroupId string = groups.outputs.fullGroupId
output approvalGroupId string = groups.outputs.approvalGroupId
