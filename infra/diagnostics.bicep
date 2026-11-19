param resourceId string
param workspaceId string
resource monitored 'Microsoft.Network/virtualNetworkGateways@2023-11-01' existing = { name: last(split(resourceId, '/')) }
resource diagnostic 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'target-evidence'
  scope: monitored
  properties: {
    workspaceId: workspaceId
    logs: [{ categoryGroup: 'allLogs', enabled: true }]
    metrics: [{ category: 'AllMetrics', enabled: true }]
  }
}
