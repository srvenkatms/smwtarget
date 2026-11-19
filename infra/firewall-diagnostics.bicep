param firewallName string
param workspaceId string
resource firewall 'Microsoft.Network/azureFirewalls@2023-11-01' existing = { name: firewallName }
resource diagnostic 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'target-evidence'
  scope: firewall
  properties: {
    workspaceId: workspaceId
    logs: [{ categoryGroup: 'allLogs', enabled: true }]
    metrics: [{ category: 'AllMetrics', enabled: true }]
  }
}
