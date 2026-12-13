targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param publicationAccessApproved bool = false

var target = loadJsonContent('../config/environment.json')
var approved = publicationAccessApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit procedure publication access approval and exact Target scope required.')
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: target.resourceGroups[2]
}
resource app 'Microsoft.App/containerApps@2025-07-01' existing = {
  scope: platform
  name: 'ca-swutgt-evidence'
}
resource writer 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(data.id, 'smwtarget-procedure-publication')
  properties: {
    roleName: 'smwtarget-procedure-publication'
    description: 'Read/write procedure blobs; no deletion, keys or account administration. The application enforces conditional creation and review.'
    type: 'CustomRole'
    assignableScopes: [data.id]
    permissions: [{
      actions: ['Microsoft.Storage/storageAccounts/blobServices/containers/read']
      notActions: []
      dataActions: [
        'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
        'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'
      ]
      notDataActions: []
    }]
  }
}
module assignment 'procedure-library-role.bicep' = {
  name: 'target-procedure-publication-access'
  scope: data
  params: {
    storageAccountName: 'sttgt${uniqueString(subscription().id, data.id)}'
    principalId: app.identity.principalId
    roleDefinitionId: writer.id
  }
}
output assignmentId string = assignment.outputs.assignmentId
