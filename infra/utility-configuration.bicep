targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param configurationApproved bool = false
param accountName string
param principalId string

var target = loadJsonContent('../config/environment.json')
var approved = configurationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit configuration storage approval and exact target required.')
}
module storage 'utility-configuration-store.bicep' = {
  name: 'target-utility-configuration-storage'
  scope: data
  params: {
    accountName: startsWith(accountName, 'cosmos-target-') ? accountName : fail('Owned Cosmos account required.')
    principalId: principalId
  }
}
output containerId string = storage.outputs.containerId
output assignmentId string = storage.outputs.assignmentId
