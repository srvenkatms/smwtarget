targetScope = 'subscription'
extension microsoftGraphV1

param apiAppId string
param spaAppId string
param ownerObjectId string
param preauthorize bool = false
@minLength(1)
param approvalReference string
@description('Approved exact private HTTPS origin; must match server configuration.')
param portalOrigin string
@description('Explicit approved Entra user object IDs; also configure server-side utility assignments.')
@minLength(1)
param readerObjectIds array
param enableConfigurationDrafts bool = false
param configurationAdminObjectIds array = []

var scopeId = guid(tenant().tenantId, 'smwtarget-evidence-read')
var roleId = guid(tenant().tenantId, 'smwtarget-evidence-reader')
var configurationScopeId = guid(tenant().tenantId, 'smwtarget-configuration-manage')
var configurationRoleId = guid(tenant().tenantId, 'smwtarget-configuration-administrator')

resource apiApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-api'
  displayName: 'smwtarget private read-only evidence API'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  owners: { relationships: [ownerObjectId] }
  identifierUris: ['api://${apiAppId}']
  api: union({
    requestedAccessTokenVersion: 2
    oauth2PermissionScopes: concat([{
      id: scopeId
      value: 'Evidence.Read'
      type: 'Admin'
      isEnabled: true
      adminConsentDisplayName: 'Read assigned Target utility evidence'
      adminConsentDescription: 'Bounded read-only cloud evidence; no PLC, deployment or Perception execution rights.'
    }], enableConfigurationDrafts ? [{
      id: configurationScopeId
      value: 'Configuration.Manage'
      type: 'Admin'
      isEnabled: true
      adminConsentDisplayName: 'Manage assigned Target utility configuration drafts'
      adminConsentDescription: 'Edit inactive configuration drafts within server-side utility grants; no plant, detection or notification activation.'
    }] : [])
  }, preauthorize ? {
    preAuthorizedApplications: [{
      appId: spaAppId
      delegatedPermissionIds: concat([scopeId], enableConfigurationDrafts ? [configurationScopeId] : [])
    }]
  } : {})
  appRoles: concat([{
    id: roleId
    value: 'Evidence.Reader'
    displayName: 'Target evidence reader'
    description: 'Read only utility evidence within independent server-side assignments.'
    allowedMemberTypes: ['User']
    isEnabled: true
  }], enableConfigurationDrafts ? [{
    id: configurationRoleId
    value: 'Configuration.Administrator'
    displayName: 'Target configuration administrator'
    description: 'Manage only explicitly assigned utility configuration; server-side action limits remain authoritative.'
    allowedMemberTypes: ['User']
    isEnabled: true
  }] : [])
}

resource apiPrincipal 'Microsoft.Graph/servicePrincipals@v1.0' = {
  appId: apiApplication.appId
  appRoleAssignmentRequired: true
  accountEnabled: true
  owners: { relationships: [ownerObjectId] }
}

resource assignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for reader in readerObjectIds: {
  principalId: reader
  resourceId: apiPrincipal.id
  appRoleId: roleId
}]
resource configurationAssignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for administrator in (enableConfigurationDrafts ? configurationAdminObjectIds : []): {
  principalId: administrator
  resourceId: apiPrincipal.id
  appRoleId: configurationRoleId
}]

resource spaApplication 'Microsoft.Graph/applications@v1.0' = {
  uniqueName: 'smwtarget-evidence-portal'
  displayName: 'smwtarget private evidence portal'
  signInAudience: 'AzureADMyOrg'
  notes: 'managedBy=smwtarget; environment=swutgt-authentication; approval=${approvalReference}'
  owners: { relationships: [ownerObjectId] }
  spa: { redirectUris: concat(['${portalOrigin}/'], enableConfigurationDrafts ? ['${portalOrigin}/administration/'] : []) }
  requiredResourceAccess: [{
    resourceAppId: apiApplication.appId
    resourceAccess: concat([{ id: scopeId, type: 'Scope' }], enableConfigurationDrafts ? [{ id: configurationScopeId, type: 'Scope' }] : [])
  }]
}

resource spaPrincipal 'Microsoft.Graph/servicePrincipals@v1.0' = {
  appId: spaApplication.appId
  appRoleAssignmentRequired: true
  accountEnabled: true
  owners: { relationships: [ownerObjectId] }
}

resource spaAssignments 'Microsoft.Graph/appRoleAssignedTo@v1.0' = [for reader in union(readerObjectIds, enableConfigurationDrafts ? configurationAdminObjectIds : []): {
  principalId: reader
  resourceId: spaPrincipal.id
  appRoleId: '00000000-0000-0000-0000-000000000000'
}]

output apiAppId string = apiApplication.appId
output spaAppId string = spaApplication.appId
output scopeId string = scopeId
output roleId string = roleId
output apiPrincipalId string = apiPrincipal.id
output spaPrincipalId string = spaPrincipal.id
output configurationScopeId string = configurationScopeId
output configurationRoleId string = configurationRoleId
