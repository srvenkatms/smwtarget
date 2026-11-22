param location string
param tags object
param workspaceName string = ''

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: empty(workspaceName) ? 'law-target-${uniqueString(subscription().id, resourceGroup().id)}' : workspaceName
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    publicNetworkAccessForIngestion: 'Disabled'
    publicNetworkAccessForQuery: 'Disabled'
    features: { enableLogAccessUsingOnlyResourcePermissions: true }
    workspaceCapping: { dailyQuotaGb: 1 }
  }
}

output name string = workspace.name
output id string = workspace.id
output customerId string = workspace.properties.customerId
