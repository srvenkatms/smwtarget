targetScope = 'resourceGroup'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param integrationApproved bool = false

var approved = integrationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == 'rg-swutgt-u001-data'
resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: approved ? 'law-target-full-d1fe7993eaa1c' : fail('Explicit approval and exact Target tenant/subscription/data group required.')
}
resource health 'Microsoft.SecurityInsights/settings@2024-03-01' existing = {
  scope: workspace
  name: 'SentinelHealth'
}
resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: health
  name: 'target-sentinel-health'
  properties: {
    workspaceId: workspace.id
    logs: [{ categoryGroup: 'allLogs', enabled: true }]
  }
}
