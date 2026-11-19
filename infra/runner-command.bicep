param location string
param vmName string
@allowed(['ready', 'register'])
param operation string
param runnerName string
@secure()
param registrationToken string = ''
resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: vmName
}
resource command 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'target-${operation}'
  location: location
  properties: {
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
    timeoutInSeconds: 2400
    source: {
      script: operation == 'ready'
        ? 'set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target-runner/guest.py ready'
        : 'set -eu\npython3 /opt/target-runner/guest.py register'
    }
    parameters: [{ name: 'TARGET_RUNNER_NAME', value: runnerName }]
    protectedParameters: operation == 'register' ? [{ name: 'ACTIONS_RUNNER_INPUT_TOKEN', value: registrationToken }] : []
  }
}
