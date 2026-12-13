targetScope = 'resourceGroup'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param rolloutApproved bool = false
@minValue(1)
@maxValue(50)
param modelCapacity int

var target = loadJsonContent('../config/environment.json')
var approved = rolloutApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[2]
module model 'monitoring-model-deployment.bicep' = {
  name: 'target-monitoring-model-update'
  params: {
    accountName: approved ? 'ai-swutgt-monitor-${uniqueString(resourceGroup().id)}' : fail('Approved exact Target tenant, subscription and platform group required.')
    modelCapacity: modelCapacity
  }
}
output modelId string = model.outputs.modelId
