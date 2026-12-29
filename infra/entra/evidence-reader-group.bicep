targetScope = 'subscription'
extension microsoftGraphV1
param evidenceAccessApproved bool = false

resource publishers 'Microsoft.Graph/groups@v1.0' existing = {
  uniqueName: 'smwtarget-approvers-publishers'
}
resource api 'Microsoft.Graph/servicePrincipals@v1.0' existing = {
  appId: 'bc09d0b7-e2f3-4909-8280-8588199ac11f'
}
resource reader 'Microsoft.Graph/appRoleAssignedTo@v1.0' = {
  principalId: evidenceAccessApproved && publishers.id == '75334937-14d7-4d26-a5b6-20ef99899869' ? publishers.id : fail('Explicit approval and the existing Target publisher group are required.')
  resourceId: api.id == '2326163e-797f-4373-b2db-5d4df6f0d942' ? api.id : fail('Only the existing Target evidence API is admitted.')
  appRoleId: guid(tenant().tenantId, 'smwtarget-evidence-reader')
}
output assignmentId string = reader.id
