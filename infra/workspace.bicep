param location string
param tags object
param workspaceName string = ''
@description('Features independently read before adopting an existing workspace; preserve Sentinel-managed settings.')
param retainedFeatures object = {}

var queryPolicy = loadJsonContent('../config/workspace-query-access.json')
var resourceName = empty(workspaceName) ? 'law-target-${uniqueString(subscription().id, resourceGroup().id)}' : workspaceName
var publicQuery = queryPolicy.publicQueryEnabled && toLower(resourceId('Microsoft.OperationalInsights/workspaces', resourceName)) == toLower(queryPolicy.workspaceResourceId)

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: resourceName
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    publicNetworkAccessForIngestion: 'Disabled'
    publicNetworkAccessForQuery: publicQuery ? (!empty(queryPolicy.approvalReference) ? 'Enabled' : fail('Owner approval is required for public demo queries.')) : 'Disabled'
    features: union(retainedFeatures, { enableLogAccessUsingOnlyResourcePermissions: true })
    workspaceCapping: { dailyQuotaGb: 1 }
  }
}

output name string = workspace.name
output id string = workspace.id
output customerId string = workspace.properties.customerId
output publicQueryAccess string = workspace.properties.publicNetworkAccessForQuery
