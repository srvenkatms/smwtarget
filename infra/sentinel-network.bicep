resource cloud 'Microsoft.Network/virtualNetworks@2023-11-01' existing = {
  name: 'vnet-cloud'
}
var tags = { managedBy: 'smwtarget', environment: 'swutgt-phase1', component: 'sentinel-runtime' }
resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-sentinel-playbook'
  location: 'westus3'
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'deny-plant'
        properties: {
          priority: 100, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '10.50.0.0/16', destinationPortRange: '*'
        }
      }
      {
        name: 'private-storage'
        properties: {
          priority: 110, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '10.60.2.0/24', destinationPortRanges: ['443', '445']
        }
      }
      {
        name: 'azure-platform-https'
        properties: {
          priority: 120, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: 'AzureCloud', destinationPortRange: '443'
        }
      }
      {
        name: 'azure-dns'
        properties: {
          priority: 130, direction: 'Outbound', access: 'Allow', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefixes: ['168.63.129.16', '10.60.3.4'], destinationPortRange: '53'
        }
      }
      {
        name: 'workflow-extension-bundles'
        properties: {
          priority: 140, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: 'AzureFrontDoor.Frontend', destinationPortRange: '443'
        }
      }
      {
        name: 'deny-other-outbound'
        properties: {
          priority: 4000, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
    ]
  }
}
resource subnet 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = {
  parent: cloud
  name: 'snet-sentinel-playbook'
  properties: {
    addressPrefix: '10.60.6.0/27'
    networkSecurityGroup: { id: nsg.id }
    delegations: [{ name: 'workflow', properties: { serviceName: 'Microsoft.Web/serverFarms' } }]
  }
}
output subnetId string = subnet.id
