param location string
param site bool
param tenantId string
param vpnAudience string
param enableHumanVpn bool
param vnetId string
param gatewayPublicId string
param firewallPublicId string = ''
param firewallPolicyId string = ''
param tags object
var prefix = site ? 'site' : 'cloud'

resource gateway 'Microsoft.Network/virtualNetworkGateways@2023-11-01' = {
  name: 'vpn-${prefix}'
  location: location
  tags: tags
  properties: union({
    gatewayType: 'Vpn'
    vpnType: 'RouteBased'
    activeActive: false
    enableBgp: true
    bgpSettings: { asn: site ? 65010 : 65521 }
    sku: { name: 'VpnGw1AZ', tier: 'VpnGw1AZ' }
    ipConfigurations: [{
      name: 'gateway'
      properties: {
        privateIPAllocationMethod: 'Dynamic'
        publicIPAddress: { id: gatewayPublicId }
        subnet: { id: '${vnetId}/subnets/GatewaySubnet' }
      }
    }]
  }, site || !enableHumanVpn ? {} : {
    vpnClientConfiguration: {
      vpnClientAddressPool: { addressPrefixes: ['10.250.0.0/24'] }
      vpnClientProtocols: ['OpenVPN']
      vpnAuthenticationTypes: ['AAD']
      aadTenant: uri(environment().authentication.loginEndpoint, '${tenantId}/')
      aadAudience: vpnAudience
      aadIssuer: 'https://sts.windows.net/${tenantId}/'
    }
    customRoutes: { addressPrefixes: ['10.50.0.0/16', '10.60.0.0/16'] }
  })
}
module firewall 'firewall-service.bicep' = if (site) {
  name: 'site-firewall-service'
  params: {
    location: location
    vnetId: vnetId
    publicIpId: firewallPublicId
    policyId: firewallPolicyId
    tags: tags
  }
}
resource resolver 'Microsoft.Network/dnsResolvers@2022-07-01' = if (!site) {
  name: 'dns-cloud'
  location: location
  tags: tags
  properties: { virtualNetwork: { id: vnetId } }
}
resource inbound 'Microsoft.Network/dnsResolvers/inboundEndpoints@2022-07-01' = if (!site) {
  parent: resolver
  name: 'private-inbound'
  location: location
  properties: {
    ipConfigurations: [{
      privateIpAllocationMethod: 'Static'
      privateIpAddress: '10.60.3.4'
      subnet: { id: '${vnetId}/subnets/snet-dns-inbound' }
    }]
  }
}
output gatewayId string = gateway.id
output firewallId string = site ? firewall!.outputs.firewallId : ''
