param edgePrincipalId string
param hmiPrincipalId string
param vmPrincipalIds array
param dcrName string
param registryName string
resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' existing = { name: dcrName }
resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = { name: registryName }
resource ingestion 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, edgePrincipalId, 'ingestion-only')
  scope: dcr
  properties: {
    principalId: edgePrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}
resource pull 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for principalId in [vmPrincipalIds[0], hmiPrincipalId, edgePrincipalId]: {
  name: guid(registry.id, principalId, 'image-pull')
  scope: registry
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
  }
}]
