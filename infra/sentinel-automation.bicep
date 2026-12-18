targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param automationApproved bool = false
param enabled bool = false
var approved = automationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? 'rg-swutgt-u001-data' : fail('Exact Target approval required.')
}
module automation 'sentinel-automation-rule.bicep' = {
  name: 'target-sentinel-incident-automation'
  scope: data
  params: { enabled: enabled }
}
