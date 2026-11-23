param principalId string
param roleDefinitionId string

resource grant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, principalId, 'smwtarget-sentinel-solution-authorization-v1')
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleDefinitionId
    description: 'Approved Sentinel dependent solution write on this disposable Target data group only.'
  }
}
output assignmentId string = grant.id
