targetScope = 'resourceGroup'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param storeWorkspaceCredential bool = false
@minLength(1)
@maxLength(256)
param approvalReference string
@secure()
@minLength(1)
param workspaceClientSecret string
@minLength(36)
@maxLength(36)
param credentialKeyId string
@minValue(1)
param expiresOn int

var approved = storeWorkspaceCredential && !empty(trim(approvalReference)) && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == 'rg-swutgt-retained-secrets'
resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: 'kv-swutgt-${uniqueString(subscription().id, 'runtime-secrets')}'
}
resource credential 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: approved ? 'waterguard-workspace-client' : fail('Explicit scoped Target workspace-credential approval required.')
  tags: {
    managedBy: 'smwtarget'
    purpose: 'waterguard-workspace-session'
    credentialKeyId: credentialKeyId
    approval: approvalReference
  }
  properties: {
    value: vault.tags.managedBy == 'smwtarget' && vault.properties.enableRbacAuthorization == true && vault.properties.publicNetworkAccess == 'Disabled' ? workspaceClientSecret : fail('Existing owned private RBAC Target vault required.')
    contentType: 'application/vnd.waterguard.confidential-client'
    attributes: { enabled: true, exp: expiresOn }
  }
}
output secretUri string = credential.properties.secretUriWithVersion
