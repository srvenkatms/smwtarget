@allowed(['sentinel', 'defender'])
param source string
param principalId string
param workspaceName string
param readBindingVerified bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}
resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'target-native-${source}-read-v1')
  properties: {
    roleName: 'Target native ${source} snapshot reader'
    description: readBindingVerified ? 'Read-only native IQ source; no alert/incident writes, response actions, licensing or connector management.' : fail('Native reader app/workspace ownership differs from the verified baseline.')
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: source == 'sentinel' ? [
        'Microsoft.SecurityInsights/incidents/read'
      ] : [
        'Microsoft.Security/alerts/read'
        'Microsoft.Security/locations/alerts/read'
      ]
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
resource sentinelGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (source == 'sentinel') {
  name: guid(workspace.id, principalId, 'target-native-sentinel-read-v1')
  scope: workspace
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.id
  }
}
resource defenderGrant 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (source == 'defender') {
  name: guid(resourceGroup().id, principalId, 'target-native-defender-read-v1')
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.id
  }
}
output roleDefinitionId string = role.id
output assignmentId string = source == 'sentinel' ? sentinelGrant!.id : defenderGrant!.id
