param location string
param vnetId string
param publicIpId string
param policyId string
param tags object
param allocated bool = true

resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' = {
  name: 'fw-site'
  location: location
  tags: tags
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Standard' }
    firewallPolicy: { id: policyId }
    threatIntelMode: 'Alert'
    additionalProperties: {}
    ipConfigurations: allocated ? [{
      name: 'firewall'
      properties: {
        subnet: { id: '${vnetId}/subnets/AzureFirewallSubnet' }
        publicIPAddress: { id: publicIpId }
      }
    }] : []
  }
}
output firewallId string = firewall.id
