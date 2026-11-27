targetScope = 'subscription'

import { TargetTenant, TargetSubscription } from 'target-profile.bicep'

@description('Explicitly approved deployment region; westus3 is a candidate, not an availability claim.')
param location string
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@description('Deployment gate is also enforced by lifecycle.py. Keep false for foundation-only deployment.')
param deploySite bool = false
param enableSentinel bool = false
param adminUsername string
param sshPublicKey string
@secure()
param windowsPassword string
@secure()
param tunnelKey string
param operatorGroupObjectId string
param administratorGroupObjectId string
param publisherObjectId string
@description('Use Microsoft-registered Azure VPN Client audience valid for this cloud and tenant.')
param vpnAudience string = 'c632b3df-fb67-4d84-bdcf-b95ad541b5c8'
param enableHumanVpn bool = true
@description('Preserve an explicitly admitted portal subnet on later base-network updates. Leave both references empty before portal provisioning.')
param evidenceSubnetNsgId string = ''
param evidenceSubnetRouteId string = ''
param foundationTrialReference string = ''
param foundationWorkspaceName string = ''
@description('Existing secret resource IDs to scope Key Vault Secrets User assignments.')
#disable-next-line secure-secrets-in-params
param hmiSecretResourceId string = ''
#disable-next-line secure-secrets-in-params
param edgeSecretResourceId string = ''
@description('Retained external vault; only its lab-side private endpoint is disposable.')
param runtimeVaultResourceId string
@description('Base64 cloud-init documents rendered from versioned bootstrap after outputs are available.')
param linuxCustomData object = {}
param linuxVmSize string = 'Standard_D2s_v4'
param windowsVmSize string = 'Standard_D2s_v4'
param linuxImageVersion string
param windowsImageVersion string
param budgetAmount int
@allowed(['Monthly', 'Quarterly', 'Annually'])
param budgetPeriod string
param budgetStartDate string
param budgetEndDate string
param budgetContactEmails array
@description('Approved estimate reference and prerequisite evidence, recorded as tags, not verification by themselves.')
@minLength(1)
@maxLength(256)
param approvalReference string

var target = loadJsonContent('../config/environment.json')
var approvedScope = tenant().tenantId == target.tenantId && subscription().subscriptionId == target.subscriptionId && allowedTenantId == target.tenantId && allowedSubscriptionId == target.subscriptionId
var tags = union({
  managedBy: 'smwtarget'
  environment: target.environment
  scope: 'phase1'
  approval: approvalReference
}, empty(foundationTrialReference) ? {} : { foundationTrial: foundationTrialReference })
resource site 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: approvedScope ? target.resourceGroups[0] : fail('Deployment context does not match the reviewed target profile.')
  location: location
  tags: tags
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: approvedScope ? target.resourceGroups[1] : fail('Deployment context does not match the reviewed target profile.')
  location: location
  tags: tags
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: approvedScope ? target.resourceGroups[2] : fail('Deployment context does not match the reviewed target profile.')
  location: location
  tags: tags
}
module cloudNetwork 'network.bicep' = {
  name: 'platform-network'
  scope: platform
  params: {
    location: location
    site: false
    tenantId: allowedTenantId
    vpnAudience: vpnAudience
    enableHumanVpn: enableHumanVpn
    evidenceSubnetNsgId: evidenceSubnetNsgId
    evidenceSubnetRouteId: evidenceSubnetRouteId
    tags: tags
  }
}
module siteNetwork 'network.bicep' = {
  name: 'site-network'
  scope: site
  params: {
    location: location
    site: true
    tenantId: allowedTenantId
    vpnAudience: vpnAudience
    enableHumanVpn: enableHumanVpn
    tags: tags
  }
}
module siteTunnel 'connection.bicep' = {
  name: 'site-tunnel'
  scope: site
  params: {
    location: location
    gatewayId: siteNetwork.outputs.gatewayId
    peerGatewayId: cloudNetwork.outputs.gatewayId
    key: tunnelKey
    tags: tags
  }
}
module cloudTunnel 'connection.bicep' = {
  name: 'platform-tunnel'
  scope: platform
  params: {
    location: location
    gatewayId: cloudNetwork.outputs.gatewayId
    peerGatewayId: siteNetwork.outputs.gatewayId
    key: tunnelKey
    tags: tags
  }
}
module stores 'data.bicep' = {
  name: 'evidence-foundations'
  scope: data
  params: {
    location: location
    tags: tags
    endpointSubnetId: cloudNetwork.outputs.endpointSubnetId
    cloudVnetId: cloudNetwork.outputs.vnetId
    enableSentinel: enableSentinel
    publisherObjectId: publisherObjectId
    runtimeVaultResourceId: runtimeVaultResourceId
    notificationEmails: budgetContactEmails
    workspaceName: foundationWorkspaceName
  }
}
module machines 'compute.bicep' = if (deploySite) {
  name: 'four-site-machines'
  scope: site
  params: {
    location: location
    tags: tags
    subnetIds: siteNetwork.outputs.workloadSubnetIds
    adminUsername: adminUsername
    sshPublicKey: sshPublicKey
    windowsPassword: windowsPassword
    linuxCustomData: linuxCustomData
    linuxVmSize: linuxVmSize
    windowsVmSize: windowsVmSize
    linuxImageVersion: linuxImageVersion
    windowsImageVersion: windowsImageVersion
    operatorGroupObjectId: operatorGroupObjectId
    administratorGroupObjectId: administratorGroupObjectId
    dcrId: stores.outputs.hostDcrId
    dceId: stores.outputs.dceId
  }
  dependsOn: [siteTunnel, cloudTunnel]
}
module operatorDns 'operator-dns.bicep' = if (enableHumanVpn) {
  name: 'operator-private-hostnames'
  scope: data
  params: {
    siteVnetId: siteNetwork.outputs.vnetId
    cloudVnetId: cloudNetwork.outputs.vnetId
    tags: tags
  }
}
module runtimeRoles 'roles.bicep' = if (deploySite) {
  name: 'runtime-data-permissions'
  scope: data
  params: {
    edgePrincipalId: machines!.outputs.principalIds[3]
    hmiPrincipalId: machines!.outputs.principalIds[1]
    vmPrincipalIds: machines!.outputs.principalIds
    dcrName: stores.outputs.dcrName
    registryName: stores.outputs.registryName
  }
}
module hmiSecretRole 'secret-role.bicep' = if (deploySite) {
  name: 'hmi-secret-access'
  scope: resourceGroup(split(hmiSecretResourceId, '/')[2], split(hmiSecretResourceId, '/')[4])
  params: {
    vaultName: split(hmiSecretResourceId, '/')[8]
    secretName: split(hmiSecretResourceId, '/')[10]
    principalId: machines!.outputs.principalIds[1]
  }
}
module edgeSecretRole 'secret-role.bicep' = if (deploySite) {
  name: 'edge-secret-access'
  scope: resourceGroup(split(edgeSecretResourceId, '/')[2], split(edgeSecretResourceId, '/')[4])
  params: {
    vaultName: split(edgeSecretResourceId, '/')[8]
    secretName: split(edgeSecretResourceId, '/')[10]
    principalId: machines!.outputs.principalIds[3]
  }
}
module siteVpnDiagnostics 'diagnostics.bicep' = {
  name: 'site-vpn-diagnostics'
  scope: site
  params: {
    resourceId: siteNetwork.outputs.gatewayId
    workspaceId: stores.outputs.foundation.workspaceId
  }
}
module cloudVpnDiagnostics 'diagnostics.bicep' = {
  name: 'cloud-vpn-diagnostics'
  scope: platform
  params: {
    resourceId: cloudNetwork.outputs.gatewayId
    workspaceId: stores.outputs.foundation.workspaceId
  }
}
module firewallDiagnostics 'firewall-diagnostics.bicep' = {
  name: 'firewall-diagnostics'
  scope: site
  params: {
    firewallName: 'fw-site'
    workspaceId: stores.outputs.foundation.workspaceId
  }
  dependsOn: [siteNetwork]
}
resource budget 'Microsoft.Consumption/budgets@2023-11-01' = {
  name: 'swutgt-phase1'
  properties: {
    category: 'Cost'
    amount: budgetAmount
    timeGrain: budgetPeriod
    timePeriod: { startDate: budgetStartDate, endDate: budgetEndDate }
    filter: {
      dimensions: {
        name: 'ResourceGroupName'
        operator: 'In'
        values: concat([site.name, data.name, platform.name], !empty(evidenceSubnetNsgId) && !empty(evidenceSubnetRouteId) ? ['rg-swutgt-evidence-managed'] : [])
      }
    }
    notifications: {
      actual80: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 80
        contactEmails: budgetContactEmails
      }
      forecast100: {
        enabled: true
        operator: 'GreaterThanOrEqualTo'
        threshold: 100
        thresholdType: 'Forecasted'
        contactEmails: budgetContactEmails
      }
    }
  }
}
output expectedSubscription string = allowedSubscriptionId
output foundation object = stores.outputs.foundation
output gatewayIds array = [siteNetwork.outputs.gatewayId, cloudNetwork.outputs.gatewayId]
output firewallId string = siteNetwork.outputs.firewallId
output privateDnsResolver string = '10.60.3.4'
output externalRoleIds array = deploySite ? [hmiSecretRole!.outputs.assignmentId, edgeSecretRole!.outputs.assignmentId] : []
output siteDeployed bool = deploySite
