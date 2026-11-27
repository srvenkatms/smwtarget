param location string
@minLength(3)
@maxLength(30)
param runReference string
@minLength(4)
@maxLength(4096)
param specBase64 string
param inspectOnly bool = false

var target = loadJsonContent('../config/environment.json')
var approvedSpec = base64(string(union(json(base64ToString(specBase64)), {
  targetScope: {
    tenantId: target.tenantId
    subscriptionId: target.subscriptionId
    resourceGroups: target.resourceGroups
  }
})))

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: 'vm-tgt-hmi'
}
resource update 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: vm
  name: 'target-update-hmi-${runReference}'
  location: location
  properties: {
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
    timeoutInSeconds: 2400
    source: {
      script: 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/hmi_update_guest.py'))} | base64 -d | python3 - --spec "$(echo ${base64(approvedSpec)} | base64 -d)" --self-source ${base64(loadTextContent('../scripts/hmi_update_guest.py'))} ${inspectOnly ? '--inspect-only' : ''}'
    }
  }
}
