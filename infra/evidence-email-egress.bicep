import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' existing = {
  name: approved ? 'nsg-evidence' : fail('Explicit email-egress approval and exact target resource group required.')
}
resource emailHttps 'Microsoft.Network/networkSecurityGroups/securityRules@2023-11-01' = {
  parent: nsg
  name: 'required-platform-5'
  properties: {
    priority: 205
    direction: 'Outbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: '*'
    sourcePortRange: '*'
    destinationAddressPrefix: 'AzureFrontDoor.Frontend'
    destinationPortRange: '443'
  }
}
output ruleId string = emailHttps.id
