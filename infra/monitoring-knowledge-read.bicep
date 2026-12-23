targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param readApproved bool = false
param storageAccountName string
@minLength(36)
@maxLength(36)
param principalId string

var target = loadJsonContent('../config/environment.json')
var approved = readApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit knowledge read approval and exact Target scope required.')
}
module access 'monitoring-knowledge-role.bicep' = {
  name: 'target-monitoring-approved-knowledge-read'
  scope: data
  params: {
    storageAccountName: startsWith(storageAccountName, 'sttgt') ? storageAccountName : fail('Existing owned Target storage account required.')
    principalId: principalId
  }
}
output assignmentId string = access.outputs.assignmentId
