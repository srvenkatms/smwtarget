targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-github-actions'
  scope: resourceGroup('rg-swutgt-authentication')
}

var writableTypes = [
  'Microsoft.Resources/deployments'
  'Microsoft.Resources/subscriptions/resourceGroups'
  'Microsoft.Resources/tags'
  'Microsoft.Compute/virtualMachines'
  'Microsoft.Compute/virtualMachines/extensions'
  'Microsoft.Compute/virtualMachines/runCommands'
  'Microsoft.Compute/disks'
  'Microsoft.Network/networkInterfaces'
  'Microsoft.Network/networkSecurityGroups'
  'Microsoft.Network/routeTables'
  'Microsoft.Network/virtualNetworks'
  'Microsoft.Network/virtualNetworks/subnets'
  'Microsoft.Network/publicIPAddresses'
  'Microsoft.Network/virtualNetworkGateways'
  'Microsoft.Network/connections'
  'Microsoft.Network/firewallPolicies'
  'Microsoft.Network/firewallPolicies/ruleCollectionGroups'
  'Microsoft.Network/azureFirewalls'
  'Microsoft.Network/dnsResolvers'
  'Microsoft.Network/dnsResolvers/inboundEndpoints'
  'Microsoft.Network/privateDnsZones'
  'Microsoft.Network/privateDnsZones/virtualNetworkLinks'
  'Microsoft.Network/privateEndpoints'
  'Microsoft.Network/privateEndpoints/privateDnsZoneGroups'
  'Microsoft.Insights/diagnosticSettings'
  'Microsoft.Insights/dataCollectionEndpoints'
  'Microsoft.Insights/dataCollectionRules'
  'Microsoft.Insights/dataCollectionRuleAssociations'
  'Microsoft.Insights/privateLinkScopes'
  'Microsoft.Insights/privateLinkScopes/scopedResources'
  'Microsoft.Insights/actionGroups'
  'Microsoft.Insights/scheduledQueryRules'
  'Microsoft.OperationalInsights/workspaces'
  'Microsoft.OperationalInsights/workspaces/tables'
  'Microsoft.Storage/storageAccounts'
  'Microsoft.Storage/storageAccounts/blobServices/containers'
  'Microsoft.DocumentDB/databaseAccounts'
  'Microsoft.DocumentDB/databaseAccounts/sqlDatabases'
  'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers'
  'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments'
  'Microsoft.Search/searchServices'
  'Microsoft.ContainerRegistry/registries'
  'Microsoft.SecurityInsights/onboardingStates'
  'Microsoft.Consumption/budgets'
]

var operations = [
  'Microsoft.Storage/storageAccounts/blobServices/write'
  'Microsoft.Resources/deployments/validate/action'
  'Microsoft.Resources/deployments/whatIf/action'
  'Microsoft.Network/virtualNetworks/join/action'
  'Microsoft.Network/virtualNetworks/subnets/join/action'
  'Microsoft.Network/publicIPAddresses/join/action'
  'Microsoft.Network/networkInterfaces/join/action'
  'Microsoft.Network/networkSecurityGroups/join/action'
  'Microsoft.Network/routeTables/join/action'
  'Microsoft.Network/firewallPolicies/join/action'
  'Microsoft.Network/privateDnsZones/join/action'
  'Microsoft.Network/dnsResolvers/join/action'
  'Microsoft.Network/networkInterfaces/effectiveRouteTable/action'
  'Microsoft.Network/networkInterfaces/effectiveNetworkSecurityGroups/action'
  'Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action'
  'Microsoft.DocumentDB/databaseAccounts/PrivateEndpointConnectionsApproval/action'
  'Microsoft.Search/searchServices/privateEndpointConnectionsApproval/action'
  'Microsoft.ContainerRegistry/registries/privateEndpointConnectionsApproval/action'
  'Microsoft.Insights/PrivateLinkScopes/PrivateEndpointConnectionsApproval/action'
]
var writeActions = [for resourceType in writableTypes: '${resourceType}/write']
var deleteActions = [for resourceType in writableTypes: '${resourceType}/delete']

resource management 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'smwtarget-phase1-resource-management-v1')
  properties: {
    roleName: 'smwtarget Phase 1 Resource Management'
    description: 'Owner-authorized subscription-scoped exact lab resource operations; no identity, role definition, Key Vault or tenant administration.'
    type: 'CustomRole'
    assignableScopes: [subscription().id]
    permissions: [{
      actions: concat(writeActions, deleteActions, operations)
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}

resource delegation 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'smwtarget-phase1-runtime-delegation-v1')
  properties: {
    roleName: 'smwtarget Phase 1 Runtime Role Delegation'
    description: 'Assign only with the mandatory role-ID/principal-type ABAC condition; no role definition management.'
    type: 'CustomRole'
    assignableScopes: [subscription().id]
    permissions: [{
      actions: [
        'Microsoft.Authorization/roleAssignments/read'
        'Microsoft.Authorization/roleAssignments/write'
        'Microsoft.Authorization/roleAssignments/delete'
      ]
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}

var runtimeRoleIds = [
  'fb879df8-f326-4884-b1cf-06f3ad86be52'
  '1c0163c0-47e6-4577-8991-ea5c82e286e4'
  'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  '7ca78c08-252a-4471-8644-bb5ff32d4ba0'
  '8311e382-0749-4cb8-b61a-304f252e45ec'
  '3913510d-42f4-4e42-8a64-420c390055eb'
  '7f951dda-4ed3-4680-a7ca-43fe172d538d'
  '4633458b-17de-408a-b874-0445c86b69e6'
]
var roleSet = join(runtimeRoleIds, ', ')
var condition = '((!(ActionMatches{\'Microsoft.Authorization/roleAssignments/write\'})) OR ((@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${roleSet}}) AND (@Request[Microsoft.Authorization/roleAssignments:PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {\'Group\', \'ServicePrincipal\'}))) AND ((!(ActionMatches{\'Microsoft.Authorization/roleAssignments/delete\'})) OR ((@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${roleSet}}) AND (@Resource[Microsoft.Authorization/roleAssignments:PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {\'Group\', \'ServicePrincipal\'})))'

resource managementGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, identity.id, management.id)
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: management.id
    description: 'User explicitly authorized subscription-scoped lab resource management, including full resource-group recreation.'
  }
}

resource delegationGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, identity.id, delegation.id)
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: delegation.id
    conditionVersion: '2.0'
    condition: condition
    description: 'Runtime role IDs and Group/ServicePrincipal only. Cannot delegate Owner, Contributor or these automation roles.'
  }
}

output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
output principalId string = identity.properties.principalId
output managementRoleId string = management.id
output delegationRoleId string = delegation.id
output delegatedRuntimeRoleIds array = runtimeRoleIds
output delegationCondition string = condition
