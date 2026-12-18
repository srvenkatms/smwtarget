targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param runtimeApproved bool = false
param settings object
param workerIdentity object
param playbookIdentity object
param sentinelPrincipalId string
param runtimeDigest string
param workflowEnabled bool = true
@minLength(1)
@maxLength(1000)
param callerCidrs array

var approved = runtimeApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource runtime 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: approved ? 'rg-swutgt-sentinel-runtime' : fail('Explicit on-demand cost approval and exact Target scope required.')
  location: 'westus3'
  tags: { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-runtime' }
}
module hosting 'sentinel-hosting.bicep' = {
  name: 'target-sentinel-hosting'
  scope: runtime
  params: {
    settings: settings
    workerIdentity: workerIdentity
    playbookIdentity: playbookIdentity
    sentinelPrincipalId: sentinelPrincipalId
    runtimeDigest: runtimeDigest
    callerCidrs: callerCidrs
    workflowEnabled: workflowEnabled
  }
}
output workflowId string = hosting.outputs.workflowId
output dispatchJobId string = hosting.outputs.dispatchJobId
