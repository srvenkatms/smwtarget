param domain string
param staticIp string
param tags object

resource cloud 'Microsoft.Network/virtualNetworks@2023-11-01' existing = {
  name: 'vnet-cloud'
}
resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: domain
  location: 'global'
  tags: tags
}
resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: dns
  name: 'evidence-cloud'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: cloud.id } }
}
resource wildcard 'Microsoft.Network/privateDnsZones/A@2020-06-01' = {
  parent: dns
  name: '*'
  properties: { ttl: 300, aRecords: [{ ipv4Address: staticIp }] }
}
resource apex 'Microsoft.Network/privateDnsZones/A@2020-06-01' = {
  parent: dns
  name: '@'
  properties: { ttl: 300, aRecords: [{ ipv4Address: staticIp }] }
}
