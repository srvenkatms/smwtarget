param location string
param gatewayId string
param peerGatewayId string
@secure()
param key string
param tags object
resource connection 'Microsoft.Network/connections@2023-11-01' = {
  name: 'site-cloud-ipsec'
  location: location
  tags: tags
  properties: {
    connectionType: 'Vnet2Vnet'
    virtualNetworkGateway1: { id: gatewayId }
    virtualNetworkGateway2: { id: peerGatewayId }
    enableBgp: true
    sharedKey: key
    connectionProtocol: 'IKEv2'
  }
}
