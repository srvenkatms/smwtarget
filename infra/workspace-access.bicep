targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
param grantAccess bool = false

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: 'id-swutgt-github-actions'
  scope: resourceGroup('rg-swutgt-authentication')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: 'rg-swutgt-u001-data'
}
resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'smwtarget-workspace-link-authorization-v1')
  properties: {
    roleName: 'smwtarget Target Workspace DCR Link Authorization'
    description: 'Administrator assigns only on the exact disposable Target workspace, not subscription scope.'
    type: 'CustomRole'
    assignableScopes: [subscription().id]
    permissions: [{
      actions: ['Microsoft.OperationalInsights/workspaces/sharedKeys/action']
      notActions: []
      dataActions: []
      notDataActions: []
    }]
  }
}
module workspaceGrant 'workspace-role.bicep' = if (grantAccess) {
  name: 'target-workspace-link-access'
  scope: data
  params: {
    workspaceName: 'law-target-${uniqueString(subscription().id, data.id)}'
    principalId: identity.properties.principalId
    roleDefinitionId: role.id
  }
}
output roleDefinitionId string = role.id
output assignmentId string = grantAccess ? workspaceGrant!.outputs.assignmentId : ''
output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
