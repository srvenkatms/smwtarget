param siteVnetId string
param cloudVnetId string
param tags object

resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'site.swutgt.internal'
  location: 'global'
  tags: tags
}
resource siteRegistration 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: zone
  name: 'site-registration'
  location: 'global'
  properties: {
    virtualNetwork: { id: siteVnetId }
    registrationEnabled: true
  }
}
resource cloudResolution 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: zone
  name: 'cloud-resolution'
  location: 'global'
  properties: {
    virtualNetwork: { id: cloudVnetId }
    registrationEnabled: false
  }
}

output zoneName string = zone.name
