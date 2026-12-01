targetScope = 'subscription'
import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
param replacementApproved bool = false
@allowed(['westus3'])
param location string
@allowed(['r1', 'r2', 'r3'])
param generation string
@minLength(1)
@maxLength(256)
param approvalReference string
param originalApprovalReference string
param machineSpecs array
param linuxCustomData object
param foundation object

var target = loadJsonContent('../config/environment.json')
var approved = replacementApproved && tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId
resource site 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: approved ? target.resourceGroups[0] : fail('Explicit replacement approval and exact target context required.')
}
var tags = {
  managedBy: 'smwtarget'
  environment: target.environment
  scope: 'phase1'
  approval: originalApprovalReference
  replacement: approvalReference
  replacementGeneration: generation
}
module machines 'replacement-machines.bicep' = {
  name: 'replacement-machines-${generation}'
  scope: site
  params: {
    location: location
    generation: generation
    tags: tags
    machineSpecs: machineSpecs
    linuxCustomData: linuxCustomData
    hostDcrId: foundation.hostDcrId
    dceId: foundation.dceId
  }
}
output vmIds array = machines.outputs.vmIds
output principalIds array = machines.outputs.principalIds
