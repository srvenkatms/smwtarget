targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param deploySessionFoundation bool = false
@minLength(1)
param approvalReference string
param cosmosAccountName string
@description('Existing owned RBAC-enabled private Target vault. Secret creation/rotation is separately approved and external to this template.')
param vaultName string
param vaultResourceGroup 'rg-swutgt-u001-data' | 'rg-swutgt-retained-secrets' = 'rg-swutgt-retained-secrets'

var target = loadJsonContent('../config/environment.json')
var approved = deploySessionFoundation && !empty(trim(approvalReference)) && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[1] : fail('Explicit scoped session-foundation approval required.')
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[2] : fail('Exact managed platform scope required.')
}
resource secrets 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? vaultResourceGroup : fail('Explicit owned Target vault scope required.')
}
resource app 'Microsoft.App/containerApps@2025-07-01' existing = {
  name: 'ca-swutgt-evidence'
  scope: platform
}
resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
  scope: secrets
}
resource cosmos 'Microsoft.DocumentDB/databaseAccounts@2024-05-15' existing = {
  name: cosmosAccountName
  scope: data
}
module store 'workspace-session-store.bicep' = {
  name: 'workspace-session-store'
  scope: data
  params: {
    accountName: startsWith(cosmosAccountName, 'cosmos-target-') && cosmos.properties.publicNetworkAccess == 'Disabled' && cosmos.tags.managedBy == 'smwtarget' ? cosmosAccountName : fail('Owned private target Cosmos account required.')
    principalId: app.tags.managedBy == 'smwtarget' ? app.identity.principalId! : fail('Existing owned application identity required.')
  }
}
module secret 'secret-role.bicep' = {
  name: 'workspace-session-secret-read'
  scope: secrets
  params: {
    vaultName: vault.properties.publicNetworkAccess == 'Disabled' && vault.properties.enableRbacAuthorization == true && vault.tags.managedBy == 'smwtarget' ? vaultName : fail('Owned private RBAC vault required.')
    secretName: 'waterguard-workspace-client'
    principalId: app.tags.managedBy == 'smwtarget' ? app.identity.principalId! : fail('Existing owned application identity required.')
  }
}
