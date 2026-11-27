import { hmiVpnNsgRule } from 'hmi-vpn-access.bicep'

param location string
param site bool
param tenantId string
param vpnAudience string
param enableHumanVpn bool = true
param evidenceSubnetNsgId string = ''
param evidenceSubnetRouteId string = ''
param tags object
var prefix = site ? 'site' : 'cloud'
var cidr = site ? '10.50' : '10.60'
var firewallIp = '10.50.0.4'
var evidenceSubnet = site || (empty(evidenceSubnetNsgId) && empty(evidenceSubnetRouteId)) ? [] : [
  {
    name: 'snet-evidence'
    properties: {
      addressPrefix: '10.60.5.0/27'
      networkSecurityGroup: {
        id: !empty(evidenceSubnetNsgId) && !empty(evidenceSubnetRouteId) ? evidenceSubnetNsgId : fail('Both admitted portal subnet references are required.')
      }
      routeTable: { id: evidenceSubnetRouteId }
      delegations: [{ name: 'container-apps', properties: { serviceName: 'Microsoft.App/environments' } }]
    }
  }
]
var zones = site ? [
  { name: 'control', cidr: '10.50.1.0/24' }
  { name: 'supervisory', cidr: '10.50.2.0/24' }
  { name: 'dmz', cidr: '10.50.4.0/24' }
] : []
var workloadSubnets = [for (zone, i) in zones: {
  name: 'snet-${zone.name}'
  properties: {
    addressPrefix: zone.cidr
    networkSecurityGroup: { id: nsgs[i].id }
    routeTable: { id: workloadRouteTables[i].id }
  }
}]

resource nsgs 'Microsoft.Network/networkSecurityGroups@2023-11-01' = [for (zone, i) in zones: {
  name: 'nsg-${zone.name}'
  location: location
  tags: tags
  properties: {
    securityRules: concat([
      {
        name: 'private-administration'
        properties: {
          priority: 100
          access: 'Allow'
          direction: 'Inbound'
          protocol: 'Tcp'
          sourceAddressPrefix: '10.250.0.0/24'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: ['22', '3389']
        }
      }
      {
        name: 'local-control-and-audit'
        properties: {
          priority: 110
          access: 'Allow'
          direction: 'Inbound'
          protocol: 'Tcp'
          sourceAddressPrefixes: i == 0 ? ['10.50.2.4', '10.50.4.4'] : i == 1 ? ['10.50.2.5', '10.50.4.4'] : ['10.250.0.0/24']
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: i == 0 ? ['502'] : i == 1 ? ['443', '8443'] : ['22']
        }
      }
      {
        name: 'deny-other-inbound'
        properties: {
          priority: 4000
          access: 'Deny'
          direction: 'Inbound'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ], i == 1 && enableHumanVpn ? [hmiVpnNsgRule] : [])
  }
}]
resource workloadRouteTables 'Microsoft.Network/routeTables@2023-11-01' = [for zone in zones: {
  name: 'rt-${zone.name}'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: false
    routes: [for (destination, i) in ['0.0.0.0/0', '10.50.1.0/24', '10.50.2.0/24', '10.50.3.0/24', '10.50.4.0/24', '10.60.0.0/16', '10.250.0.0/24']: {
      name: 'inspect-${i}'
      properties: {
        addressPrefix: destination
        nextHopType: 'VirtualAppliance'
        nextHopIpAddress: firewallIp
      }
    }]
  }
}]
resource gatewayRoutes 'Microsoft.Network/routeTables@2023-11-01' = if (site) {
  name: 'rt-site-gateway'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: false
    routes: [for (destination, i) in ['10.50.1.0/24', '10.50.2.0/24', '10.50.3.0/24', '10.50.4.0/24']: {
      name: 'return-inspection-${i}'
      properties: { addressPrefix: destination, nextHopType: 'VirtualAppliance', nextHopIpAddress: firewallIp }
    }]
  }
}
resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'vnet-${prefix}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['${cidr}.0.0/16'] }
    dhcpOptions: { dnsServers: site ? ['10.60.3.4'] : [] }
    subnets: concat([
      {
        name: 'GatewaySubnet'
        properties: union({ addressPrefix: '${cidr}.254.0/27' }, site ? { routeTable: { id: gatewayRoutes!.id } } : {})
      }
    ], site ? concat([
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '10.50.0.0/26' } }
      {
        name: 'snet-management'
        properties: {
          addressPrefix: '10.50.3.0/24'
          networkSecurityGroup: { id: managementNsg!.id }
          routeTable: { id: managementRoutes!.id }
        }
      }
    ], workloadSubnets) : [
      { name: 'snet-endpoints', properties: { addressPrefix: '10.60.2.0/24', privateEndpointNetworkPolicies: 'Disabled' } }
      {
        name: 'snet-dns-inbound'
        properties: {
          addressPrefix: '10.60.3.0/27'
          delegations: [{ name: 'dns', properties: { serviceName: 'Microsoft.Network/dnsResolvers' } }]
        }
      }
    ], evidenceSubnet)
  }
}
resource managementRoutes 'Microsoft.Network/routeTables@2023-11-01' = if (site) {
  name: 'rt-management'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: false
    routes: [for (destination, i) in ['0.0.0.0/0', '10.50.0.0/16', '10.60.0.0/16', '10.250.0.0/24']: {
      name: 'inspect-management-${i}'
      properties: { addressPrefix: destination, nextHopType: 'VirtualAppliance', nextHopIpAddress: firewallIp }
    }]
  }
}
resource managementNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = if (site) {
  name: 'nsg-management'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'deny-inbound'
        properties: {
          priority: 100, direction: 'Inbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
      {
        name: 'private-services'
        properties: {
          priority: 100, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '10.60.2.0/24', destinationPortRange: '443'
        }
      }
      {
        name: 'reviewed-dns-udp'
        properties: {
          priority: 110, direction: 'Outbound', access: 'Allow', protocol: 'Udp'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefixes: ['10.60.3.4', '168.63.129.16'], destinationPortRange: '53'
        }
      }
      {
        name: 'reviewed-dns-tcp'
        properties: {
          priority: 111, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefixes: ['10.60.3.4', '168.63.129.16'], destinationPortRange: '53'
        }
      }
      {
        name: 'azure-guest-agent'
        properties: {
          priority: 120, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '168.63.129.16', destinationPortRanges: ['80', '32526']
        }
      }
      {
        name: 'firewall-filtered-public-dependencies'
        properties: {
          priority: 130, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'Internet', destinationPortRanges: ['80', '443']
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
resource gatewayPublic 'Microsoft.Network/publicIPAddresses@2023-11-01' = {
  name: 'pip-vpn-${prefix}'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}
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
        publicIPAddress: { id: gatewayPublic.id }
        subnet: { id: '${vnet.id}/subnets/GatewaySubnet' }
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
resource firewallPublic 'Microsoft.Network/publicIPAddresses@2023-11-01' = if (site) {
  name: 'pip-site-firewall'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}
resource policy 'Microsoft.Network/firewallPolicies@2023-11-01' = if (site) {
  name: 'policy-site'
  location: location
  tags: tags
  properties: { sku: { tier: 'Standard' }, threatIntelMode: 'Deny' }
}
resource rules 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-11-01' = if (site) {
  parent: policy
  name: 'reviewed-conduits'
  properties: {
    priority: 100
    ruleCollections: [
      {
        name: 'private-conduits'
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        priority: 100
        action: { type: 'Allow' }
        rules: [
          { name: 'hmi-control', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.50.2.4'], destinationAddresses: ['10.50.1.4'], destinationPorts: ['502'] }
          { name: 'edge-read', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.50.4.4'], destinationAddresses: ['10.50.1.4'], destinationPorts: ['502'] }
          { name: 'operator-hmi', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.50.2.5'], destinationAddresses: ['10.50.2.4'], destinationPorts: ['443'] }
          { name: 'edge-hmi-audit', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.50.4.4'], destinationAddresses: ['10.50.2.4'], destinationPorts: ['8443'] }
          { name: 'human-admin', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.250.0.0/24'], destinationAddresses: ['10.50.1.4', '10.50.2.4', '10.50.2.5', '10.50.4.4'], destinationPorts: ['22', '3389'] }
          { name: 'private-services', ruleType: 'NetworkRule', ipProtocols: ['TCP'], sourceAddresses: ['10.50.0.0/16'], destinationAddresses: ['10.60.2.0/24'], destinationPorts: ['443'] }
          { name: 'private-dns', ruleType: 'NetworkRule', ipProtocols: ['UDP', 'TCP'], sourceAddresses: ['10.50.0.0/16'], destinationAddresses: ['10.60.3.4'], destinationPorts: ['53'] }
        ]
      }
      {
        name: 'operator-azure-activation'
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        priority: 150
        action: { type: 'Allow' }
        rules: [{
          name: 'windows-license-activation'
          ruleType: 'NetworkRule'
          ipProtocols: ['TCP']
          sourceAddresses: ['10.50.2.5']
          destinationAddresses: ['20.118.99.224', '40.83.235.53']
          destinationPorts: ['1688']
        }]
      }
      {
        name: 'bootstrap-and-native-identity'
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        priority: 200
        action: { type: 'Allow' }
        rules: [{
          name: 'supported-dependencies'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.1.4', '10.50.2.4', '10.50.2.5', '10.50.4.4']
          protocols: [{ protocolType: 'Https', port: 443 }, { protocolType: 'Http', port: 80 }]
          targetFqdns: [
            'azure.archive.ubuntu.com'
            'security.ubuntu.com'
            'packages.microsoft.com'
            split(environment().authentication.loginEndpoint, '/')[2]
            'device.${split(environment().authentication.loginEndpoint, '/')[2]}'
            'enterpriseregistration.windows.net'
            'pas.windows.net'
            '*${environment().suffixes.keyvaultDns}'
            '*.blob.${environment().suffixes.storage}'
          ]
        }, {
          name: 'operator-windows-update'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.2.5']
          protocols: [{ protocolType: 'Https', port: 443 }]
          fqdnTags: ['WindowsUpdate']
        }, {
          name: 'defender-streamlined-core-and-updates'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.1.4', '10.50.2.4', '10.50.2.5', '10.50.4.4']
          protocols: [{ protocolType: 'Https', port: 443 }]
          targetFqdns: [
            '*.endpoint.security.microsoft.com'
            'definitionupdates.microsoft.com'
            'go.microsoft.com'
            '*.download.microsoft.com'
            'www.microsoft.com'
          ]
        }, {
          name: 'defender-onboarding-cyber-data'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.1.4', '10.50.2.4', '10.50.2.5', '10.50.4.4']
          protocols: [{ protocolType: 'Https', port: 443 }]
          targetFqdns: ['events.data.microsoft.com']
        }, {
          name: 'linux-defender-configuration'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.1.4', '10.50.2.4', '10.50.4.4']
          protocols: [{ protocolType: 'Https', port: 443 }]
          targetFqdns: ['config.edge.skype.com']
        }, {
          name: 'operator-certificate-validation'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.2.5']
          protocols: [{ protocolType: 'Http', port: 80 }]
          targetFqdns: ['www.microsoft.com', 'crl.microsoft.com', 'ctldl.windowsupdate.com']
        }, {
          name: 'temporary-runner-only'
          ruleType: 'ApplicationRule'
          sourceAddresses: ['10.50.3.4']
          protocols: [{ protocolType: 'Https', port: 443 }, { protocolType: 'Http', port: 80 }]
          targetFqdns: [
            'azure.archive.ubuntu.com'
            'security.ubuntu.com'
            'packages.microsoft.com'
            'github.com'
            'api.github.com'
            'raw.githubusercontent.com'
            'codeload.github.com'
            '*.actions.githubusercontent.com'
            'objects.githubusercontent.com'
            'objects-origin.githubusercontent.com'
            'github-releases.githubusercontent.com'
            'release-assets.githubusercontent.com'
            'results-receiver.actions.githubusercontent.com'
            '*.blob.${environment().suffixes.storage}'
            'pypi.org'
            'files.pythonhosted.org'
            split(environment().resourceManager, '/')[2]
            split(environment().authentication.loginEndpoint, '/')[2]
          ]
        }]
      }
    ]
  }
}
module vpnHmi 'hmi-vpn-access.bicep' = if (site && enableHumanVpn) {
  name: 'vpn-hmi-https'
  dependsOn: [nsgs, policy]
}
resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' = if (site) {
  name: 'fw-site'
  location: location
  tags: tags
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Standard' }
    firewallPolicy: { id: policy!.id }
    ipConfigurations: [{
      name: 'firewall'
      properties: {
        subnet: { id: '${vnet.id}/subnets/AzureFirewallSubnet' }
        publicIPAddress: { id: firewallPublic!.id }
      }
    }]
  }
}
resource resolver 'Microsoft.Network/dnsResolvers@2022-07-01' = if (!site) {
  name: 'dns-cloud'
  location: location
  tags: tags
  properties: { virtualNetwork: { id: vnet.id } }
}
resource inbound 'Microsoft.Network/dnsResolvers/inboundEndpoints@2022-07-01' = if (!site) {
  parent: resolver
  name: 'private-inbound'
  location: location
  properties: {
    ipConfigurations: [{
      privateIpAllocationMethod: 'Static'
      privateIpAddress: '10.60.3.4'
      subnet: { id: '${vnet.id}/subnets/snet-dns-inbound' }
    }]
  }
}
output vnetId string = vnet.id
output gatewayId string = gateway.id
output endpointSubnetId string = '${vnet.id}/subnets/snet-endpoints'
output workloadSubnetIds array = [for zone in zones: '${vnet.id}/subnets/snet-${zone.name}']
output firewallId string = site ? firewall!.id : ''
