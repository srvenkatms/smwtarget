@export()
var hmiVpnNsgRule = {
  name: 'vpn-hmi-https'
  properties: {
    priority: 120
    access: 'Allow'
    direction: 'Inbound'
    protocol: 'Tcp'
    sourceAddressPrefix: '10.250.0.0/24'
    sourcePortRange: '*'
    destinationAddressPrefix: '10.50.2.4'
    destinationPortRange: '443'
  }
}

resource supervisory 'Microsoft.Network/networkSecurityGroups@2023-11-01' existing = {
  name: 'nsg-supervisory'
}
resource https 'Microsoft.Network/networkSecurityGroups/securityRules@2023-11-01' = {
  parent: supervisory
  name: hmiVpnNsgRule.name
  properties: hmiVpnNsgRule.properties
}
resource policy 'Microsoft.Network/firewallPolicies@2023-11-01' existing = {
  name: 'policy-site'
}
resource conduits 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = {
  parent: policy
  name: 'vpn-hmi-https'
  properties: {
    priority: 110
    ruleCollections: [{
      name: 'vpn-hmi-https'
      ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
      priority: 100
      action: { type: 'Allow' }
      rules: [{
        name: 'vpn-hmi-https'
        ruleType: 'NetworkRule'
        ipProtocols: ['TCP']
        sourceAddresses: ['10.250.0.0/24']
        destinationAddresses: ['10.50.2.4']
        destinationPorts: ['443']
      }]
    }]
  }
}
