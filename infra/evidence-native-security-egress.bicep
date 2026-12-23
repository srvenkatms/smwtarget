import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' existing = {
  name: approved ? 'nsg-evidence' : fail('Explicit native security ARM-egress approval and exact target resource group required.')
}
resource armHttps 'Microsoft.Network/networkSecurityGroups/securityRules@2023-11-01' = {
  parent: nsg
  name: 'native-security-arm-https'
  properties: {
    priority: 207
    direction: 'Outbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: '10.60.5.0/27'
    sourcePortRange: '*'
    destinationAddressPrefix: 'AzureResourceManager'
    destinationPortRange: '443'
  }
}
output ruleId string = armHttps.id
