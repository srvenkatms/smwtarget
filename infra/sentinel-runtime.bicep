targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param runtimeApproved bool = false
param settings object
param workerIdentity object
param playbookIdentity object
param sentinelPrincipalId string
param packageSha256 string
param runtimeDigest string

var approved = runtimeApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource runtime 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: approved ? 'rg-swutgt-sentinel-runtime' : fail('Explicit on-demand cost approval and exact Target scope required.')
  location: 'westus3'
  tags: { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-runtime' }
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: 'rg-swutgt-platform'
}
resource cloud 'Microsoft.Network/virtualNetworks@2023-11-01' existing = {
  name: 'vnet-cloud'
  scope: platform
}
resource playbookSubnet 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' existing = {
  parent: cloud
  name: 'snet-sentinel-playbook'
}
module network 'sentinel-network.bicep' = {
  name: 'target-sentinel-network'
  scope: platform
}
module hosting 'sentinel-hosting.bicep' = {
  name: 'target-sentinel-hosting'
  scope: runtime
  params: {
    settings: settings
    workerIdentity: workerIdentity
    playbookIdentity: playbookIdentity
    sentinelPrincipalId: sentinelPrincipalId
    subnetId: playbookSubnet.id
    packageSha256: packageSha256
    runtimeDigest: runtimeDigest
  }
  dependsOn: [network]
}
output workflowId string = hosting.outputs.workflowId
