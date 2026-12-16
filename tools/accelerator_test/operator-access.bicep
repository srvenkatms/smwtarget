targetScope = 'resourceGroup'

@description('Object ID of the explicitly approved, currently authenticated test operator.')
@minLength(36)
@maxLength(36)
param operatorPrincipalId string

@allowed(['User', 'ServicePrincipal'])
param operatorPrincipalType string

var approved = tenant().tenantId == 'bf1ec2d4-2d62-4f9f-9e96-5e82d57a79cf' && subscription().subscriptionId == 'cdc3a3af-3639-47eb-89d6-31497f8b169f' && toLower(resourceGroup().name) == 'rg-swutgt-u001-data'

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' existing = {
  name: approved ? 'dcr-target-evidence' : fail('Only the approved Target tenant, subscription and data resource group are admitted.')
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(dcr.id, operatorPrincipalId, 'accelerator-test-ingestion')
  scope: dcr
  properties: {
    principalId: operatorPrincipalId
    principalType: operatorPrincipalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}

output roleAssignmentId string = publisher.id
