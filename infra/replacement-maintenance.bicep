import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@allowed(['westus3'])
param location string
@allowed(['r1', 'r2', 'r3'])
param generation string
@allowed(['hmi', 'gateway'])
param role string
@allowed(['verify-secret', 'activate', 'health'])
param operation string
@minLength(32)
@maxLength(32)
param requestId string
param expectedVmId string
param expectedPayloadSha256 string
param replacementApprovalReference string
var target = loadJsonContent('../config/environment.json')
resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: 'vm-tgt-${role}-${generation}'
}
var approved = tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[0] && vm.properties.vmId == expectedVmId && vm.tags.managedBy == 'smwtarget' && vm.tags.environment == target.environment && vm.tags.replacement == replacementApprovalReference && vm.tags.replacementGeneration == generation
resource command 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'target-maintenance-v1'
  location: location
  properties: {
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
    timeoutInSeconds: 900
    source: {
      script: approved ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/replacement_guest.py'))} | base64 -d | python3 -' : fail('Replacement VM identity, ownership and generation must match.')
    }
    parameters: [
      { name: 'TARGET_REPLACEMENT_OPERATION', value: operation }
      { name: 'TARGET_REPLACEMENT_REQUEST', value: requestId }
      { name: 'TARGET_REPLACEMENT_VM_ID', value: expectedVmId }
      { name: 'TARGET_PAYLOAD_SHA256', value: expectedPayloadSha256 }
    ]
  }
}
