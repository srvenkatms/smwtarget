param principalId string
param workspaceName string
@description('Separate reviewed opt-in; default evidence deployments do not add network-diagnostic access.')
param includeNetworkDiagnostics bool = false
@description('Explicit additional logical utility only. Preserves the original utility and all existing native-source conditions.')
param includeUtilitySync bool = false

var target = loadJsonContent('../config/environment.json')
var utilityCondition = includeUtilitySync ? '''
          AND (
            @Resource[Microsoft.OperationalInsights/workspaces/tables/record:UtilityId<$key_case_sensitive$>] StringEquals 'utility-demo-001'
            OR @Resource[Microsoft.OperationalInsights/workspaces/tables/record:UtilityId<$key_case_sensitive$>] StringEquals 'utility-sync'
          )
''' : '''
          AND @Resource[Microsoft.OperationalInsights/workspaces/tables/record:UtilityId<$key_case_sensitive$>] StringEquals 'utility-demo-001'
'''
var firewallId = resourceId(target.resourceGroups[0], 'Microsoft.Network/azureFirewalls', 'fw-site')
var siteVpnId = resourceId(target.resourceGroups[0], 'Microsoft.Network/virtualNetworkGateways', 'vpn-site')
var cloudVpnId = resourceId(target.resourceGroups[2], 'Microsoft.Network/virtualNetworkGateways', 'vpn-cloud')
var networkCondition = includeNetworkDiagnostics ? replace(replace(replace('''
        OR (
          @Resource[Microsoft.OperationalInsights/workspaces/tables:name] StringEquals 'AzureDiagnostics'
          AND (
            @Resource[Microsoft.OperationalInsights/workspaces/tables/record:_ResourceId<$key_case_sensitive$>] StringEqualsIgnoreCase '__FIREWALL_ID__'
            OR @Resource[Microsoft.OperationalInsights/workspaces/tables/record:_ResourceId<$key_case_sensitive$>] StringEqualsIgnoreCase '__SITE_VPN_ID__'
            OR @Resource[Microsoft.OperationalInsights/workspaces/tables/record:_ResourceId<$key_case_sensitive$>] StringEqualsIgnoreCase '__CLOUD_VPN_ID__'
          )
        )
''', '__FIREWALL_ID__', firewallId), '__SITE_VPN_ID__', siteVpnId), '__CLOUD_VPN_ID__', cloudVpnId) : ''

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}
resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'evidence-conditional-reader')
  properties: {
    roleName: 'Target evidence conditional data reader'
    description: 'Workspace-only bounded evidence query role; mandatory table/utility conditions on assignment.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: ['Microsoft.OperationalInsights/workspaces/query/read']
      notActions: []
      dataActions: ['Microsoft.OperationalInsights/workspaces/tables/data/read']
      notDataActions: []
    }]
  }
}
resource grant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(workspace.id, principalId, 'evidence-conditional-reader')
  scope: workspace
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role.name)
    conditionVersion: '2.0'
    condition: replace(replace('''
    (
      !(ActionMatches{'Microsoft.OperationalInsights/workspaces/tables/data/read'})
      OR
      (
        (
          @Resource[Microsoft.OperationalInsights/workspaces/tables:name] StringEquals 'TargetEvidence_CL'
          __UTILITY_CONDITION__
        )
        OR @Resource[Microsoft.OperationalInsights/workspaces/tables:name] ForAllOfAnyValues:StringEquals {'Heartbeat', 'Syslog', 'Event'}
        __NETWORK_CONDITION__
      )
    )
    ''', '__NETWORK_CONDITION__', networkCondition), '__UTILITY_CONDITION__', utilityCondition)
  }
}
output assignmentId string = grant.id
