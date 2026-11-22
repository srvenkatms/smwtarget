param location string
param tags object
param subnetIds array
param adminUsername string
param sshPublicKey string
@secure()
param windowsPassword string
param linuxCustomData object
param linuxVmSize string
param windowsVmSize string
param linuxImageVersion string
param windowsImageVersion string
param operatorGroupObjectId string
param administratorGroupObjectId string
param dcrId string
param dceId string
var specs = [
  { name: 'plant', ip: '10.50.1.4', subnet: 0, windows: false }
  { name: 'hmi', ip: '10.50.2.4', subnet: 1, windows: false }
  { name: 'operator', ip: '10.50.2.5', subnet: 1, windows: true }
  { name: 'gateway', ip: '10.50.4.4', subnet: 2, windows: false }
]
resource nics 'Microsoft.Network/networkInterfaces@2023-11-01' = [for spec in specs: {
  name: 'nic-tgt-${spec.name}'
  location: location
  tags: tags
  properties: {
    enableIPForwarding: false
    ipConfigurations: [{
      name: 'private'
      properties: {
        privateIPAllocationMethod: 'Static'
        privateIPAddress: spec.ip
        subnet: { id: subnetIds[spec.subnet] }
      }
    }]
  }
}]
resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for (spec, i) in specs: {
  name: 'vm-tgt-${spec.name}'
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: spec.windows ? windowsVmSize : linuxVmSize }
    securityProfile: { securityType: 'TrustedLaunch', uefiSettings: { secureBootEnabled: true, vTpmEnabled: true } }
    storageProfile: {
      imageReference: spec.windows ? {
        publisher: 'MicrosoftWindowsServer', offer: 'WindowsServer', sku: '2022-datacenter-azure-edition', version: windowsImageVersion
      } : {
        publisher: 'Canonical', offer: 'ubuntu-24_04-lts', sku: 'server', version: linuxImageVersion
      }
      osDisk: { createOption: 'FromImage', managedDisk: { storageAccountType: 'StandardSSD_LRS' }, deleteOption: 'Delete' }
    }
    osProfile: union({
      computerName: spec.windows ? 'vm-tgt-${spec.name}' : 'tgt-${spec.name}'
      adminUsername: adminUsername
    }, spec.windows ? {
      adminPassword: windowsPassword
      windowsConfiguration: {
        provisionVMAgent: true
        enableAutomaticUpdates: true
        patchSettings: { patchMode: 'AutomaticByPlatform', assessmentMode: 'AutomaticByPlatform' }
      }
    } : {
      customData: linuxCustomData[spec.name]
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: { publicKeys: [{ path: '/home/${adminUsername}/.ssh/authorized_keys', keyData: sshPublicKey }] }
        patchSettings: { patchMode: 'AutomaticByPlatform', assessmentMode: 'AutomaticByPlatform' }
      }
    })
    networkProfile: { networkInterfaces: [{ id: nics[i].id, properties: { deleteOption: 'Delete' } }] }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}]
resource ama 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = [for (spec, i) in specs: {
  parent: vms[i]
  name: spec.windows ? 'AzureMonitorWindowsAgent' : 'AzureMonitorLinuxAgent'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: spec.windows ? 'AzureMonitorWindowsAgent' : 'AzureMonitorLinuxAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}]
resource entraLogin 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = {
  parent: vms[2]
  name: 'AADLoginForWindows'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.ActiveDirectory'
    type: 'AADLoginForWindows'
    typeHandlerVersion: '2.0'
    autoUpgradeMinorVersion: true
  }
}
resource windowsAudit 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = {
  parent: vms[2]
  name: 'selected-audit-policy'
  location: location
  properties: {
    publisher: 'Microsoft.Compute'
    type: 'CustomScriptExtension'
    typeHandlerVersion: '1.10'
    autoUpgradeMinorVersion: true
    settings: {
      commandToExecute: 'powershell -NoProfile -NonInteractive -Command "$ErrorActionPreference=\'Stop\'; & auditpol /set /subcategory:\'{0CCE9215-69AE-11D9-BED3-505054503030}\' /success:enable /failure:enable; if($LASTEXITCODE){exit $LASTEXITCODE}; & auditpol /set /subcategory:\'{0CCE922B-69AE-11D9-BED3-505054503030}\' /success:enable; exit $LASTEXITCODE"'
    }
  }
}
resource associations 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = [for (spec, i) in specs: {
  name: 'target-host-collection'
  scope: vms[i]
  properties: { dataCollectionRuleId: dcrId }
}]
resource endpointAssociations 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = [for (spec, i) in specs: {
  name: 'configurationAccessEndpoint'
  scope: vms[i]
  properties: { dataCollectionEndpointId: dceId }
}]
resource operatorLogin 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vms[2].id, operatorGroupObjectId, 'operator-login')
  scope: vms[2]
  properties: {
    principalId: operatorGroupObjectId
    principalType: 'Group'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'fb879df8-f326-4884-b1cf-06f3ad86be52')
  }
}
resource administratorLogin 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vms[2].id, administratorGroupObjectId, 'admin-login')
  scope: vms[2]
  properties: {
    principalId: administratorGroupObjectId
    principalType: 'Group'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '1c0163c0-47e6-4577-8991-ea5c82e286e4')
  }
}
output principalIds array = [for i in range(0, length(specs)): vms[i].identity.principalId]
