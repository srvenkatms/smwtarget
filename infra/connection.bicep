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
    // The connection REST API accepts gateway ID references, not inline gateway definitions.
    #disable-next-line BCP035
    virtualNetworkGateway1: { id: gatewayId }
    #disable-next-line BCP035
    virtualNetworkGateway2: { id: peerGatewayId }
    enableBgp: true
    sharedKey: key
    connectionProtocol: 'IKEv2'
  }
}
