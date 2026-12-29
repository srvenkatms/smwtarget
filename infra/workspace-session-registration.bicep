targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param configureWorkspaceCallback bool = false
@minLength(1)
param approvalReference string
param portalOrigin string

module registration 'entra/workspace-session-registration.bicep' = {
  name: 'waterguard-workspace-callback'
  params: {
    allowedTenantId: allowedTenantId
    allowedSubscriptionId: allowedSubscriptionId
    configureWorkspaceCallback: configureWorkspaceCallback
    approvalReference: approvalReference
    portalOrigin: portalOrigin
  }
}
output clientId string = registration.outputs.clientId
