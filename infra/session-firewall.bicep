targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@allowed(['westus3'])
param location string
param powerChangeApproved bool = false
param allocated bool = true
@minLength(1)
@maxLength(256)
param approvalReference string

var target = loadJsonContent('../config/environment.json')
var approved = powerChangeApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource site 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[0] : fail('Explicit firewall power approval and exact source scope required.')
}
resource existingFirewall 'Microsoft.Network/azureFirewalls@2023-11-01' existing = {
  name: 'fw-site'
  scope: site
}
var ownershipMatches = existingFirewall.tags.managedBy == 'smwtarget' && existingFirewall.tags.environment == target.environment && existingFirewall.tags.approval == approvalReference
module firewall 'firewall-service.bicep' = {
  name: 'site-session-firewall'
  scope: site
  params: {
    location: location
    vnetId: '${site.id}/providers/Microsoft.Network/virtualNetworks/vnet-site'
    publicIpId: '${site.id}/providers/Microsoft.Network/publicIPAddresses/pip-site-firewall'
    policyId: '${site.id}/providers/Microsoft.Network/firewallPolicies/policy-site'
    tags: ownershipMatches ? existingFirewall.tags : fail('Existing firewall ownership and approval must match.')
    allocated: allocated
  }
}
