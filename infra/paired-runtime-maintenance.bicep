import { TargetTenant, TargetSubscription } from 'target-profile.bicep'
param allowedTenantId TargetTenant
param allowedSubscriptionId TargetSubscription
@allowed(['westus3'])
param location string
@allowed(['hmi', 'gateway'])
param role string
@allowed(['stage', 'apply', 'verify', 'rollback'])
param operation string
@minLength(32)
@maxLength(32)
param requestId string
param specBase64 string
@maxLength(64000)
param guestBundleBase64 string
param replacementApprovalReference string
var target = loadJsonContent('../config/environment.json')
var spec = json(base64ToString(specBase64))
var binding = spec.bindings[role]
resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: 'vm-tgt-${role}-r1'
}
resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' existing = {
  name: 'nic-tgt-${role}-r1'
}
var approved = tenant().tenantId == allowedTenantId && subscription().subscriptionId == allowedSubscriptionId && resourceGroup().name == target.resourceGroups[0] && vm.id == binding.id && vm.properties.vmId == binding.vmId && vm.identity.principalId == binding.principalId && vm.properties.storageProfile.osDisk.managedDisk.id == binding.osDiskId && vm.tags.managedBy == 'smwtarget' && vm.tags.environment == target.environment && vm.tags.replacement == replacementApprovalReference && vm.tags.replacementGeneration == 'r1' && length(vm.properties.networkProfile.networkInterfaces) == 1 && vm.properties.networkProfile.networkInterfaces[0].id == nic.id && nic.id == binding.nicId && length(nic.properties.ipConfigurations) == 1 && nic.properties.ipConfigurations[0].properties.privateIPAddress == binding.privateIP && nic.properties.ipConfigurations[0].properties.privateIPAllocationMethod == 'Static' && !contains(nic.properties.ipConfigurations[0].properties, 'publicIPAddress') && nic.properties.enableIPForwarding == false
var loader = replace('''
import base64, hashlib, json, os, sys, types, zlib
spec = json.loads(base64.b64decode(os.environ["TARGET_MIGRATION_SPEC"], validate=True))
bundle = base64.b64decode("__SOURCES__", validate=True)
if hashlib.sha256(bundle).hexdigest() != spec["guestBundleSha256"]:
    raise ValueError("Guest source bundle differs from the reviewed migration")
decoder = zlib.decompressobj()
decoded = decoder.decompress(bundle, 256001)
if len(decoded) > 256000 or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
    raise ValueError("Guest source exceeds the bounded single-bundle contract")
sources = json.loads(decoded)
names = ("hmi_update_guest", "paired_runtime", "replacement_guest", "paired_runtime_guest")
if set(sources) != set(names):
    raise ValueError("Unexpected guest modules")
for name in names:
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(sources[name], name + ".py", "exec"), module.__dict__)
print(json.dumps(sys.modules["paired_runtime_guest"].run(
    spec,
    json.loads(os.environ["TARGET_MIGRATION_SCOPE"]), os.environ["TARGET_MIGRATION_ROLE"],
    os.environ["TARGET_MIGRATION_OPERATION"], os.environ["TARGET_MIGRATION_REQUEST"])))
''', '__SOURCES__', guestBundleBase64)
resource command 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'target-maintenance-v1'
  location: location
  properties: {
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
    timeoutInSeconds: 900
    source: {
      script: approved ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loader)} | base64 -d | python3 -' : fail('Exact active replacement identity, ownership, disk and private NIC binding required.')
    }
    parameters: [
      { name: 'TARGET_MIGRATION_SPEC', value: specBase64 }
      { name: 'TARGET_MIGRATION_SCOPE', value: string({ tenantId: allowedTenantId, subscriptionId: allowedSubscriptionId }) }
      { name: 'TARGET_MIGRATION_ROLE', value: role }
      { name: 'TARGET_MIGRATION_OPERATION', value: operation }
      { name: 'TARGET_MIGRATION_REQUEST', value: requestId }
    ]
  }
}
