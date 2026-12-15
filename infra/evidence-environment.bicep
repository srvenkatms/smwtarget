@allowed(['westus3'])
param location string
param tags object
param workspaceId string
param nativeSecurityEgressApproved bool = false

var subnetPrefix = '10.60.5.0/27'
var environmentName = 'cae-swutgt-evidence'
var infrastructureGroup = 'rg-swutgt-evidence-managed'
var platformRules = [for (service, i) in [
  'MicrosoftContainerRegistry', 'AzureFrontDoor.FirstParty', 'AzureActiveDirectory', 'AzureMonitor', 'Storage.WestUS3', 'AzureFrontDoor.Frontend', 'CognitiveServicesManagement'
]: {
  name: 'required-platform-${i}'
  properties: {
    priority: 200 + i, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
    sourceAddressPrefix: '*', sourcePortRange: '*'
    destinationAddressPrefix: service, destinationPortRange: '443'
  }
}]
resource cloud 'Microsoft.Network/virtualNetworks@2023-11-01' existing = {
  name: 'vnet-cloud'
}
resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-evidence'
  location: location
  tags: tags
  properties: {
    securityRules: concat([
      {
        name: 'vpn-https-only'
        properties: {
          priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '10.250.0.0/24', sourcePortRange: '*'
          destinationAddressPrefix: subnetPrefix, destinationPortRanges: ['443', '31443']
        }
      }
      {
        name: 'managed-load-balancer-probes'
        properties: {
          priority: 110, direction: 'Inbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: 'AzureLoadBalancer', sourcePortRange: '*'
          destinationAddressPrefix: subnetPrefix, destinationPortRange: '30000-32767'
        }
      }
      {
        name: 'environment-internal-inbound'
        properties: {
          priority: 120, direction: 'Inbound', access: 'Allow', protocol: '*'
          sourceAddressPrefix: subnetPrefix, sourcePortRange: '*'
          destinationAddressPrefix: subnetPrefix, destinationPortRange: '*'
        }
      }
      {
        name: 'deny-other-inbound'
        properties: {
          priority: 4000, direction: 'Inbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
      {
        name: 'deny-plant-network'
        properties: {
          priority: 100, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '10.50.0.0/16', destinationPortRange: '*'
        }
      }
      {
        name: 'environment-internal-outbound'
        properties: {
          priority: 110, direction: 'Outbound', access: 'Allow', protocol: '*'
          sourceAddressPrefix: subnetPrefix, sourcePortRange: '*'
          destinationAddressPrefix: subnetPrefix, destinationPortRange: '*'
        }
      }
      {
        name: 'private-evidence-and-registry'
        properties: {
          priority: 120, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '10.60.2.0/24', destinationPortRange: '443'
        }
      }
      {
        name: 'reviewed-dns-udp'
        properties: {
          priority: 130, direction: 'Outbound', access: 'Allow', protocol: 'Udp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefixes: ['168.63.129.16', '10.60.3.4'], destinationPortRange: '53'
        }
      }
      {
        name: 'reviewed-dns-tcp'
        properties: {
          priority: 131, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefixes: ['168.63.129.16', '10.60.3.4'], destinationPortRange: '53'
        }
      }
      {
        name: 'deny-other-outbound'
        properties: {
          priority: 4000, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*'
          destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
    ], platformRules, nativeSecurityEgressApproved ? [{
      name: 'native-security-arm-https'
      properties: {
        priority: 207, direction: 'Outbound', access: 'Allow', protocol: 'Tcp'
        sourceAddressPrefix: subnetPrefix, sourcePortRange: '*'
        destinationAddressPrefix: 'AzureResourceManager', destinationPortRange: '443'
      }
    }] : [])
  }
}
resource routes 'Microsoft.Network/routeTables@2023-11-01' = {
  name: 'rt-evidence'
  location: location
  tags: tags
  properties: {
    routes: [{
      name: 'no-plant-route'
      properties: { addressPrefix: '10.50.0.0/16', nextHopType: 'None' }
    }]
  }
}
resource subnet 'Microsoft.Network/virtualNetworks/subnets@2023-11-01' = {
  parent: cloud
  name: 'snet-evidence'
  properties: {
    addressPrefix: subnetPrefix
    networkSecurityGroup: { id: nsg.id }
    routeTable: { id: routes.id }
    delegations: [{ name: 'container-apps', properties: { serviceName: 'Microsoft.App/environments' } }]
  }
}
resource pullIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-evidence-pull'
  location: location
  tags: tags
}
resource environment 'Microsoft.App/managedEnvironments@2025-07-01' = {
  name: environmentName
  location: location
  tags: tags
  properties: {
    infrastructureResourceGroup: infrastructureGroup
    publicNetworkAccess: 'Disabled'
    vnetConfiguration: { internal: true, infrastructureSubnetId: subnet.id }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
    appLogsConfiguration: { destination: 'azure-monitor' }
  }
}
resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'evidence-selected-logs'
  scope: environment
  properties: {
    workspaceId: workspaceId
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { category: 'ContainerAppSystemLogs', enabled: true }
      { category: 'ContainerAppConsoleLogs', enabled: true }
    ]
  }
}
output environmentName string = environment.name
output defaultDomain string = environment.properties.defaultDomain
output staticIp string = environment.properties.staticIp
output managedInfrastructureGroup string = infrastructureGroup
output pullIdentityId string = pullIdentity.id
output pullPrincipalId string = pullIdentity.properties.principalId
output nsgId string = nsg.id
output routeId string = routes.id
