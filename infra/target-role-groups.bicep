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
    fullMemberObjectIds: fullMemberObjectIds
    retainedApiRoles: retainedApiRoles
  }
}
module ownership 'entra/target-role-group-owners.bicep' = {
  name: 'target-application-role-group-ownership'
  params: {
    ownerObjectId: ownerObjectId
  }
  dependsOn: [groups]
}
output fullGroupId string = groups.outputs.fullGroupId
output approvalGroupId string = groups.outputs.approvalGroupId
