targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param integrationApproved bool = false
param publisherObjectId string
param settings object
param workerIdentity object
param playbookIdentity object

var approved = integrationApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource data 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? 'rg-swutgt-u001-data' : fail('Explicit approval and exact Target tenant/subscription required.')
}
resource platform 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: 'rg-swutgt-platform'
}
module health 'sentinel-health.bicep' = {
  name: 'target-sentinel-health'
  scope: data
  params: {
    allowedTenantId: allowedTenantId
    allowedSubscriptionId: allowedSubscriptionId
    integrationApproved: integrationApproved
  }
}
module foundation 'sentinel-storage.bicep' = {
  name: 'target-sentinel-retained-foundation'
  scope: data
  params: {
    settings: settings
    publisherObjectId: publisherObjectId
    workerIdentity: workerIdentity
    playbookIdentity: playbookIdentity
  }
}
module evidence 'evidence-read-access.bicep' = {
  name: 'target-sentinel-evidence-reader'
  scope: data
  params: {
    principalId: workerIdentity.principalId
    workspaceName: settings.workspaceName
  }
}
module email 'sentinel-email-access.bicep' = {
  name: 'target-sentinel-initial-email'
  scope: platform
  params: {
    principalId: playbookIdentity.principalId
    communicationName: settings.communicationName
  }
}
output workerBinding object = workerIdentity
output playbookBinding object = playbookIdentity
