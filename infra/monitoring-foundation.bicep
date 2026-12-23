targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param monitoringApproved bool = false
param principalId string
param cosmosAccountName string
param deployModel bool = false
param deployAgent bool = false
@minValue(1)
@maxValue(50)
param modelCapacity int = 1
var target = loadJsonContent('../config/environment.json')
var approved = monitoringApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[2] : fail('Explicit monitoring approval and exact Target scope required.')
}
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Exact Target data group required.')
}
module services 'monitoring-services.bicep' = {
  name: 'target-monitoring-services'
  scope: platform
  params: {
    principalId: principalId
    deployModel: deployModel
    deployAgent: deployAgent
    modelCapacity: modelCapacity
  }
}
module state 'monitoring-store.bicep' = {
  name: 'target-monitoring-workflow-storage'
  scope: data
  params: {
    accountName: startsWith(cosmosAccountName, 'cosmos-target-') ? cosmosAccountName : fail('Owned Cosmos account required.')
    principalId: principalId
  }
}
output projectEndpoint string = services.outputs.projectEndpoint
output agentReconcilerName string = services.outputs.agentReconcilerName
output agentReconcilerNames array = services.outputs.agentReconcilerNames
output emailEndpoint string = services.outputs.emailEndpoint
output senderAddress string = services.outputs.senderAddress
