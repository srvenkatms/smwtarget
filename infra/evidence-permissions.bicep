targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param accessApproved bool = false
param preauthorize bool = false
@minLength(1)
@maxLength(256)
param approvalReference string
@minLength(36)
@maxLength(36)
param apiAppId string
@minLength(36)
@maxLength(36)
param spaAppId string
@minLength(36)
@maxLength(36)
param ownerObjectId string
@minLength(36)
@maxLength(36)
param readerObjectId string
param portalOrigin string
param enableConfigurationDrafts bool = false
param configurationAdminObjectIds array = []

var approved = accessApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
module permissions 'entra/evidence-permissions.bicep' = {
  name: 'target-owned-evidence-permissions'
  params: {
    approvalReference: approved ? approvalReference : fail('Explicit owned-API access approval and exact target required.')
    preauthorize: preauthorize
    apiAppId: apiAppId
    spaAppId: spaAppId
    ownerObjectId: ownerObjectId
    readerObjectIds: [readerObjectId]
    portalOrigin: startsWith(portalOrigin, 'https://ca-swutgt-evidence.') && endsWith(portalOrigin, '.azurecontainerapps.io') && !contains(substring(portalOrigin, 8), '/') ? portalOrigin : fail('Actual private Container Apps origin required.')
    enableConfigurationDrafts: enableConfigurationDrafts
    configurationAdminObjectIds: enableConfigurationDrafts && empty(configurationAdminObjectIds) ? fail('Explicit configuration administrator IDs required.') : configurationAdminObjectIds
  }
}

output expectedTenant string = allowedTenantId
output expectedSubscription string = allowedSubscriptionId
output apiAppId string = permissions.outputs.apiAppId
output spaAppId string = permissions.outputs.spaAppId
output apiPrincipalId string = permissions.outputs.apiPrincipalId
output spaPrincipalId string = permissions.outputs.spaPrincipalId
output scopeId string = permissions.outputs.scopeId
output roleId string = permissions.outputs.roleId
output configurationScopeId string = permissions.outputs.configurationScopeId
output configurationRoleId string = permissions.outputs.configurationRoleId
