targetScope = 'subscription'
extension microsoftGraphV1

param apiAppId string
param spaAppId string
param fullMemberObjectIds array
param retainedApiRoles array

var fullRoleId = guid(tenant().tenantId, 'smwtarget-approver-publisher')
var approvalRoleId = guid(tenant().tenantId, 'smwtarget-approver')
var roles = [
  { id: fullRoleId, value: 'Target.ApproverPublisher', displayName: 'Target approver and publisher', description: 'Import, approve and publish within explicit Target server-side utility grants.', allowedMemberTypes: ['User'], isEnabled: true }
  { id: approvalRoleId, value: 'Target.Approver', displayName: 'Target approver', description: 'Review and approve within explicit Target utility grants; no import, editing or publication.', allowedMemberTypes: ['User'], isEnabled: true }
]

resource apiApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-api'
  displayName: 'smwtarget private read-only evidence API'
  appRoles: concat(retainedApiRoles, roles)
}
resource fullGroup 'Microsoft.Graph/groups@v1.0' = {
  uniqueName: 'smwtarget-approvers-publishers'
  displayName: 'Target Approvers and Publishers'
  description: 'managedBy=smwtarget; scoped Target application access only; no Azure or Defender role.'
  mailEnabled: false
  mailNickname: 'smwtarget-approvers-publishers'
  securityEnabled: true
  isAssignableToRole: false
  members: { relationships: fullMemberObjectIds }
}
resource approvalGroup 'Microsoft.Graph/groups@v1.0' = {
  uniqueName: 'smwtarget-approvers'
  displayName: 'Target Approvers'
  description: 'managedBy=smwtarget; Target approval only; no import, editing or publication.'
  mailEnabled: false
  mailNickname: 'smwtarget-approvers'
  securityEnabled: true
  isAssignableToRole: false
}
resource apiPrincipal 'Microsoft.Graph/servicePrincipals@v1.0' existing = { appId: apiAppId }
resource spaPrincipal 'Microsoft.Graph/servicePrincipals@v1.0' existing = { appId: spaAppId }
resource fullAssignment 'Microsoft.Graph/appRoleAssignedTo@v1.0' = {
  principalId: fullGroup.id
  resourceId: apiPrincipal.id
  appRoleId: fullRoleId
  dependsOn: [apiApplication]
}
resource fullEvidenceAssignment 'Microsoft.Graph/appRoleAssignedTo@v1.0' = {
  principalId: fullGroup.id
  resourceId: apiPrincipal.id
  appRoleId: guid(tenant().tenantId, 'smwtarget-evidence-reader')
  dependsOn: [apiApplication]
}
resource approvalAssignment 'Microsoft.Graph/appRoleAssignedTo@v1.0' = {
  principalId: approvalGroup.id
  resourceId: apiPrincipal.id
  appRoleId: approvalRoleId
  dependsOn: [apiApplication]
}
resource signInAssignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for index in range(0, 2): {
  principalId: index == 0 ? fullGroup.id : approvalGroup.id
  resourceId: spaPrincipal.id
  appRoleId: '00000000-0000-0000-0000-000000000000'
}]
output fullGroupId string = fullGroup.id
output approvalGroupId string = approvalGroup.id
