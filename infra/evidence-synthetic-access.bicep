@description('The existing portal system identity; no tenant, subscription or RG-wide data write role.')
param principalId string
resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' existing = {
  name: 'dcr-target-evidence'
}
resource ingestion 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, principalId, 'synthetic-lab-ingestion-only')
  scope: dcr
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}
output roleAssignmentId string = ingestion.id
