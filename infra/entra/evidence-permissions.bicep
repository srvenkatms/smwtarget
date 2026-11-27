targetScope = 'subscription'
extension microsoftGraphV1

param apiAppId string
@minLength(1)
param approvalReference string
@description('Approved exact private HTTPS origin; must match server configuration.')
param portalOrigin string
@description('Explicit approved Entra user object IDs; also configure server-side utility assignments.')
@minLength(1)
param readerObjectIds array

var scopeId = guid(tenant().tenantId, 'smwtarget-evidence-read')
var roleId = guid(tenant().tenantId, 'smwtarget-evidence-reader')

resource apiApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-api'
  displayName: 'smwtarget private read-only evidence API'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  identifierUris: ['api://${apiAppId}']
  api: {
    requestedAccessTokenVersion: 2
    oauth2PermissionScopes: [{
      id: scopeId
      value: 'Evidence.Read'
      type: 'Admin'
      isEnabled: true
      adminConsentDisplayName: 'Read assigned Target utility evidence'
      adminConsentDescription: 'Bounded read-only cloud evidence; no PLC, deployment or Perception execution rights.'
    }]
  }
  appRoles: [{
    id: roleId
    value: 'Evidence.Reader'
    displayName: 'Target evidence reader'
    description: 'Read only utility evidence within independent server-side assignments.'
    allowedMemberTypes: ['User']
    isEnabled: true
  }]
}

resource apiPrincipal 'Microsoft.Graph/servicePrincipals@v1.0' = {
  appId: apiApplication.appId
  appRoleAssignmentRequired: true
  accountEnabled: true
}

resource assignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for reader in readerObjectIds: {
  principalId: reader
  resourceId: apiPrincipal.id
  appRoleId: roleId
}]

resource spaApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-portal'
  displayName: 'smwtarget private evidence portal'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  spa: { redirectUris: ['${portalOrigin}/'] }
  requiredResourceAccess: [{
    resourceAppId: apiApplication.appId
    resourceAccess: [{ id: scopeId, type: 'Scope' }]
  }]
}

output apiAppId string = apiApplication.appId
output spaAppId string = spaApplication.appId
output scopeId string = scopeId
output roleId string = roleId
