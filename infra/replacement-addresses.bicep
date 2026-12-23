import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param addressChangeApproved bool = false
param originalApprovalReference string
param nicConfigurations array
var target = loadJsonContent('../config/environment.json')
var approved = addressChangeApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[0]
resource nics 'Microsoft.Network/networkInterfaces@2023-11-01' = [for nic in nicConfigurations: {
  name: approved && contains(['nic-tgt-hmi', 'nic-tgt-gateway'], nic.name) && nic.tags.managedBy == 'smwtarget' && nic.tags.environment == target.environment && nic.tags.approval == originalApprovalReference
    ? nic.name : fail('Only the two exactly owned original NICs may change reserved addresses.')
  location: nic.location
  tags: nic.tags
  properties: nic.properties
}]
