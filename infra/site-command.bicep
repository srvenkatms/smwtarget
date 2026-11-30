param location string
@allowed(['vm-tgt-plant', 'vm-tgt-hmi', 'vm-tgt-gateway', 'vm-tgt-operator'])
param vmName string
@allowed(['verify-secret', 'activate', 'inspect', 'repair-logging', 'repair-binding', 'trust-hmi-ca', 'accept-cloud-loss', 'native-health', 'verify-boundaries', 'accept-plant-loss', 'ensure-operator-idle', 'diagnose-collection', 'repair-collector', 'diagnose-native', 'preview-hmi', 'configure-native', 'diagnose-operator-login'])
param operation string
@minLength(3)
@maxLength(30)
param runReference string
param secretUri string = ''
param payloadSha256 string = ''
param publicCertificateBase64 string = ''
param publicCertificateSha256 string = ''
param diagnosticStart string = ''
param diagnosticEnd string = ''
@maxLength(32)
param verificationRequest string = ''
param verificationMaintenanceApproved bool = false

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
    timeoutInSeconds: operation == 'diagnose-operator-login' ? 180 : 2400
    source: {
      script: operation == 'verify-secret' && !empty(verificationRequest)
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/verification_reuse.py'))} | base64 -d | python3 - --request "$(echo ${base64(verificationRequest)} | base64 -d)"${verificationMaintenanceApproved ? ' --quiesce' : ''}'
        : operation == 'diagnose-operator-login'
        ? loadTextContent('../scripts/operator_login_diagnostics.ps1')
        : operation == 'configure-native'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/configure_native.py'))} | base64 -d | python3 - --health-source ${base64(loadTextContent('../scripts/native_security.py'))}'
        : operation == 'preview-hmi'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/operator_preview.py'))} | base64 -d | python3 - --guest'
        : operation == 'diagnose-native'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/native_security.py'))} | base64 -d | python3 - --guest --schema-only'
        : operation == 'repair-collector'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/repair_collector.py'))} | base64 -d | python3 - --collector-source ${base64(loadTextContent('../site/target/collector.py'))} --self-source ${base64(loadTextContent('../scripts/repair_collector.py'))}'
        : operation == 'diagnose-collection'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/collection_diagnostics.py'))} | base64 -d | python3 - --from "$(echo ${base64(diagnosticStart)} | base64 -d)" --through "$(echo ${base64(diagnosticEnd)} | base64 -d)"'
        : operation == 'ensure-operator-idle'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/site_boundaries.py'))} | base64 -d | python3 - --guest --ensure-idle'
        : operation == 'accept-plant-loss'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/plant_faults.py'))} | base64 -d | python3 - --guest --reference "$(echo ${base64(runReference)} | base64 -d)"'
        : operation == 'verify-boundaries'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/site_boundaries.py'))} | base64 -d | python3 - --guest'
        : operation == 'native-health'
        ? (vmName == 'vm-tgt-operator'
          ? loadTextContent('../scripts/native_security.ps1')
          : 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/native_security.py'))} | base64 -d | python3 - --guest')
        : operation == 'accept-cloud-loss'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/cloud_loss_guest.py'))} | base64 -d | python3 - --reference "$(echo ${base64(runReference)} | base64 -d)"'
        : operation == 'trust-hmi-ca'
        ? loadTextContent('../scripts/operator_trust.ps1')
        : operation == 'inspect'
        ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/site_health.py'))} | base64 -d | python3 - --guest --hmi-update-source ${base64(loadTextContent('../scripts/hmi_update_guest.py'))}'
        : operation == 'repair-logging' || operation == 'repair-binding'
          ? 'set -eu\ncloud-init status --wait >/dev/null\necho ${base64(loadTextContent('../scripts/repair_logging.py'))} | base64 -d | python3 - --operation ${operation} --guest-bootstrap ${base64(loadTextContent('../scripts/vm_bootstrap.py'))}'
          : 'set -eu\ncloud-init status --wait >/dev/null\npython3 /opt/target/site_command.py ${operation}'
    }
    parameters: operation == 'trust-hmi-ca' ? [
      { name: 'CertificateBase64', value: publicCertificateBase64 }
      { name: 'CertificateSha256', value: publicCertificateSha256 }
    ] : concat([
      { name: 'TARGET_SECRET_URI', value: secretUri }
      { name: 'TARGET_PAYLOAD_SHA256', value: payloadSha256 }
    ], empty(verificationRequest) ? [] : [
      { name: 'TARGET_VERIFICATION_REQUEST', value: verificationRequest }
    ])
  }
}
