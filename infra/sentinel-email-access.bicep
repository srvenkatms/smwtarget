param principalId string
param communicationName string
resource communication 'Microsoft.Communication/communicationServices@2023-04-01' existing = {
  name: communicationName
}
resource grant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(communication.id, principalId, 'sentinel-initial-notification')
  scope: communication
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', guid(resourceGroup().id, 'monitoring-email-send'))
  }
}
