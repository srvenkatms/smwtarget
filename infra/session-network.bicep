targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@allowed(['westus3'])
param location string
param recreateApproved bool = false
@minLength(1)
@maxLength(256)
param approvalReference string
@minLength(4)
@maxLength(63)
param workspaceName string
@minLength(36)
@maxLength(36)
param vpnAudience string = 'c632b3df-fb67-4d84-bdcf-b95ad541b5c8'
@secure()
param tunnelKey string
var target = loadJsonContent('../config/environment.json')
var approved = recreateApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
var tags = {
  managedBy: 'smwtarget'
  environment: target.environment
  scope: 'phase1'
  approval: approvalReference
}
resource site 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[0] : fail('Explicit network recreation approval and exact source scope required.')
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[2] : fail('Explicit network recreation approval and exact source scope required.')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Exact retained data scope required.')
}
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
  scope: data
}
module siteServices 'network-services.bicep' = {
  name: 'site-session-network'
  scope: site
  params: {
    location: location
    site: true
    tenantId: allowedTenantId
    vpnAudience: vpnAudience
    enableHumanVpn: true
    vnetId: '${site.id}/providers/Microsoft.Network/virtualNetworks/vnet-site'
    gatewayPublicId: '${site.id}/providers/Microsoft.Network/publicIPAddresses/pip-vpn-site'
    firewallPublicId: '${site.id}/providers/Microsoft.Network/publicIPAddresses/pip-site-firewall'
    firewallPolicyId: '${site.id}/providers/Microsoft.Network/firewallPolicies/policy-site'
    tags: tags
  }
}
module cloudServices 'network-services.bicep' = {
  name: 'cloud-session-network'
  scope: platform
  params: {
    location: location
    site: false
    tenantId: allowedTenantId
    vpnAudience: vpnAudience
    enableHumanVpn: true
    vnetId: '${platform.id}/providers/Microsoft.Network/virtualNetworks/vnet-cloud'
    gatewayPublicId: '${platform.id}/providers/Microsoft.Network/publicIPAddresses/pip-vpn-cloud'
    tags: tags
  }
}
module siteTunnel 'connection.bicep' = {
  name: 'site-session-tunnel'
  scope: site
  params: {
    location: location
    gatewayId: siteServices.outputs.gatewayId
    peerGatewayId: cloudServices.outputs.gatewayId
    key: tunnelKey
    tags: tags
  }
}
module cloudTunnel 'connection.bicep' = {
  name: 'cloud-session-tunnel'
  scope: platform
  params: {
    location: location
    gatewayId: cloudServices.outputs.gatewayId
    peerGatewayId: siteServices.outputs.gatewayId
    key: tunnelKey
    tags: tags
  }
}
module siteDiagnostics 'diagnostics.bicep' = {
  name: 'site-session-diagnostics'
  scope: site
  params: { resourceId: siteServices.outputs.gatewayId, workspaceId: workspace.id }
}
module cloudDiagnostics 'diagnostics.bicep' = {
  name: 'cloud-session-diagnostics'
  scope: platform
  params: { resourceId: cloudServices.outputs.gatewayId, workspaceId: workspace.id }
}
module firewallDiagnostics 'firewall-diagnostics.bicep' = {
  name: 'firewall-session-diagnostics'
  scope: site
  params: { firewallName: 'fw-site', workspaceId: workspace.id }
  dependsOn: [siteServices]
}
