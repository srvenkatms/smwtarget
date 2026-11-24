@minLength(36)
@maxLength(36)
param principalId string
@minLength(1)
@maxLength(256)
param approvalReference string

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: 'vm-tgt-operator'
}
resource login 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vm.id, principalId, 'operator-user-login')
  scope: vm
  properties: {
    principalId: principalId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'fb879df8-f326-4884-b1cf-06f3ad86be52')
    description: 'Approved Target desktop user login only. Approval: ${approvalReference}'
  }
}
output assignmentId string = login.id
