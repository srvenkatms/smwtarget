targetScope = 'subscription'
extension microsoftGraphV1

param appId string
param approvalReference string
param operatorGroupObjectId string
param administratorGroupObjectId string

var permissionId = guid(tenant().tenantId, 'smwtarget-phase1-vpn-scope')
var roleId = guid(tenant().tenantId, 'smwtarget-phase1-vpn-user')
var clientId = 'c632b3df-fb67-4d84-bdcf-b95ad541b5c8'

resource application 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-phase1-human-vpn'
  displayName: 'smwtarget Phase 1 human VPN'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  identifierUris: ['api://${appId}']
  api: {
    requestedAccessTokenVersion: 1
    oauth2PermissionScopes: [{
      id: permissionId
      value: 'VPN.Access'
      type: 'Admin'
      isEnabled: true
      adminConsentDisplayName: 'Connect to smwtarget Phase 1 VPN'
      adminConsentDescription: 'Allow the Microsoft-registered Azure VPN Client to connect to this utility lab.'
    }]
    preAuthorizedApplications: [{
      appId: clientId
      delegatedPermissionIds: [permissionId]
    }]
  }
  appRoles: [{
    id: roleId
    value: 'VPN.User'
    displayName: 'Target VPN user'
    description: 'Human VPN access for approved Target operators and administrators.'
    allowedMemberTypes: ['User']
    isEnabled: true
  }]
}

resource principal 'Microsoft.Graph/servicePrincipals@v1.0' = {
  appId: application.appId
  appRoleAssignmentRequired: true
  accountEnabled: true
  tags: ['WindowsAzureActiveDirectoryIntegratedApp']
}

resource assignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for group in [
  operatorGroupObjectId
  administratorGroupObjectId
]: {
  principalId: group
  resourceId: principal.id
  appRoleId: roleId
}]

output audience string = application.appId
output servicePrincipalId string = principal.id
