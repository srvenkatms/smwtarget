param location string
@allowed(['r1', 'r2', 'r3'])
param generation string
param tags object
param machineSpecs array
param linuxCustomData object
param hostDcrId string
param dceId string
var roles = ['hmi', 'gateway']
var ips = ['10.50.2.4', '10.50.4.4']
var subnetNames = ['snet-supervisory', 'snet-dmz']
resource nics 'Microsoft.Network/networkInterfaces@2023-11-01' = [for (role, i) in roles: {
  name: 'nic-tgt-${role}-${generation}'
  location: location
  tags: tags
  properties: {
    enableIPForwarding: false
    ipConfigurations: [{
      name: 'private'
      properties: {
        privateIPAllocationMethod: 'Static'
        privateIPAddress: ips[i]
        subnet: { id: resourceId('Microsoft.Network/virtualNetworks/subnets', 'vnet-site', subnetNames[i]) }
      }
    }]
  }
}]
resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for (role, i) in roles: {
  name: 'vm-tgt-${role}-${generation}'
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: machineSpecs[i].vmSize }
    securityProfile: { securityType: 'TrustedLaunch', uefiSettings: { secureBootEnabled: true, vTpmEnabled: true } }
    storageProfile: {
      imageReference: machineSpecs[i].imageReference
      osDisk: { createOption: 'FromImage', managedDisk: { storageAccountType: 'StandardSSD_LRS' }, deleteOption: 'Detach' }
    }
    osProfile: {
      computerName: 'tgt-${role}-${generation}'
      adminUsername: machineSpecs[i].adminUsername
      customData: linuxCustomData[role]
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: { publicKeys: machineSpecs[i].sshPublicKeys }
        patchSettings: { patchMode: 'AutomaticByPlatform', assessmentMode: 'AutomaticByPlatform' }
      }
    }
    networkProfile: { networkInterfaces: [{ id: nics[i].id, properties: { deleteOption: 'Detach' } }] }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}]
resource ama 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = [for (role, i) in roles: {
  parent: vms[i]
  name: 'AzureMonitorLinuxAgent'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: 'AzureMonitorLinuxAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}]
resource rules 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = [for (role, i) in roles: {
  name: 'target-host-collection'
  scope: vms[i]
  properties: { dataCollectionRuleId: hostDcrId }
}]
resource endpoints 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = [for (role, i) in roles: {
  name: 'configurationAccessEndpoint'
  scope: vms[i]
  properties: { dataCollectionEndpointId: dceId }
}]
output principalIds array = [for i in range(0, 2): vms[i].identity.principalId]
output vmIds array = [for i in range(0, 2): vms[i].id]
