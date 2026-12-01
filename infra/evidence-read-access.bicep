param principalId string
param workspaceName string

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
    roleDefinitionId: role.id
    conditionVersion: '2.0'
    condition: '''
    (
      !(ActionMatches{'Microsoft.OperationalInsights/workspaces/tables/data/read'})
      OR
      (
        (
          @Resource[Microsoft.OperationalInsights/workspaces/tables:name] StringEquals 'TargetEvidence_CL'
          AND @Resource[Microsoft.OperationalInsights/workspaces/tables/record:UtilityId<$key_case_sensitive$>] StringEquals 'utility-demo-001'
        )
        OR @Resource[Microsoft.OperationalInsights/workspaces/tables:name] ForAllOfAnyValues:StringEquals {'Heartbeat', 'Syslog', 'Event'}
      )
    )
    '''
  }
}
output assignmentId string = grant.id
