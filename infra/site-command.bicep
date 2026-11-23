param location string
@allowed(['vm-tgt-plant', 'vm-tgt-hmi', 'vm-tgt-gateway'])
param vmName string
@allowed(['verify-secret', 'activate', 'inspect', 'repair-logging', 'repair-binding'])
param operation string
@minLength(3)
@maxLength(30)
param runReference string
param secretUri string = ''
param payloadSha256 string = ''

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: vmName
}
resource command 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'target-${operation}-${runReference}'
  location: location
  properties: {
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
    timeoutInSeconds: 2400
    source: {
      script: operation == 'inspect'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/site_health.py'))} | base64 -d | python3 - --guest'
        : operation == 'repair-logging' || operation == 'repair-binding'
          ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/repair_logging.py'))} | base64 -d | python3 - --operation ${operation} --guest-bootstrap ${base64(loadTextContent('../scripts/vm_bootstrap.py'))}'
          : 'set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target/site_command.py ${operation}'
    }
    parameters: [
      { name: 'TARGET_SECRET_URI', value: secretUri }
      { name: 'TARGET_PAYLOAD_SHA256', value: payloadSha256 }
    ]
  }
}
