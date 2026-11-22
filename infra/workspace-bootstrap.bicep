targetScope = 'subscription'

@allowed(['bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf'])
param allowedTenantId string
@allowed(['cdc3a3af-3639-47eb-89d6-31497f8b169f'])
param allowedSubscriptionId string
@allowed(['westus3'])
param location string
@minLength(1)
@maxLength(256)
param approvalReference string
param foundationTrialReference string = ''
param fullDeploymentReference string = ''
param workspaceName string

var tags = union({
  managedBy: 'smwtarget'
  environment: 'swutgt-phase1'
  scope: 'phase1'
  approval: approvalReference
}, empty(fullDeploymentReference) ? {
  foundationTrial: foundationTrialReference
} : {
  targetRun: fullDeploymentReference
})
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-swutgt-u001-data'
  location: location
  tags: tags
}
module workspace 'workspace.bicep' = {
  name: 'trial-workspace'
  scope: data
  params: { location: location, tags: tags, workspaceName: workspaceName }
}
output workspaceId string = workspace.outputs.id
output runReference string = empty(fullDeploymentReference) ? foundationTrialReference : fullDeploymentReference
output approvalReference string = approvalReference
output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
