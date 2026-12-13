import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' existing = {
  name: approved ? 'nsg-evidence' : fail('Explicit Foundry service-tag egress approval and exact target resource group required.')
}
resource foundryHttps 'Microsoft.Network/networkSecurityGroups/securityRules@2023-11-01' = {
  parent: nsg
  name: 'required-platform-6'
  properties: {
    priority: 206
    direction: 'Outbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: '*'
    sourcePortRange: '*'
    destinationAddressPrefix: 'CognitiveServicesManagement'
    destinationPortRange: '443'
  }
}
output ruleId string = foundryHttps.id
